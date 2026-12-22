from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import os
from hashlib import sha256
import json
from math import ceil
from time import monotonic
import logging
from pathlib import Path
from threading import RLock
from typing import Literal
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from llm_scan import GroqDemoModel, GroqScanError, REPOSITORY_MAX_FINDINGS, SOURCE_EXTENSIONS, build_llm_report
from repository_review import NoReadableSourceError, build_repository_report, verify_report_evidence
from report_policy import ReportPolicy, audit_report_policy
from report_privacy import protect_llm_report, redact_report_label
from multi_scan import candidates, coverage, local_model_config, scan_ai, scan_javascript, scan_native
from accounts import SESSION_COOKIE, AccountStore, register_auth
from review import ModelConfig, Patch, PatchStrategy, available_patches, model_review, propose_patch, source_digest, triage
from vulnerability_scanner import iter_python_sources, scan_sources


class ScanRequest(BaseModel):
    repository: str = Field(default=".", min_length=1, max_length=4096)
    focus: Literal["security", "quality"] = "security"
    all_chunks: bool = False
    report_policy: ReportPolicy | None = None


class PatchRequest(BaseModel):
    strategy: PatchStrategy


class PatchApproval(BaseModel):
    checksum: str = Field(pattern=r"^[a-f0-9]{64}$")


@dataclass
class ScanRecord:
    owner_id: int
    repository: Path
    report: dict
    digests: dict[str, str]
    patches: dict[str, Patch] = field(default_factory=dict)

    def checked_source(self, finding: dict) -> str:
        relative = finding["file"]
        candidate = self.repository / relative
        try:
            resolved = candidate.resolve(strict=True)
            if resolved != candidate or not resolved.is_relative_to(self.repository):
                raise ValueError("Source path changed.")
            source = resolved.read_text(encoding="utf-8")
            if source_digest(source) != self.digests[relative]:
                raise ValueError("Source contents changed.")
        except (OSError, ValueError, RuntimeError) as error:
            raise HTTPException(409, "Source changed since the scan. Run a new scan before reviewing a patch.") from error
        return source


# Keep only model responses in bounded, process-local memory, never on disk.
_CHECKPOINT_SECONDS = 30 * 60
_MAX_CHECKPOINTS = 12
_MAX_CHECKPOINT_BYTES = 1024 * 1024


@dataclass
class ScanCheckpoint:
    expires_at: float
    wait_until: float = 0
    busy: bool = False
    byte_count: int = 0
    answers: dict[str, str] = field(default_factory=dict)

    def review(self, model):
        def decide(messages):
            digest = sha256(json.dumps(messages, sort_keys=True).encode()).hexdigest()
            saved = self.answers.get(digest)
            if saved is not None:
                return json.loads(saved)
            answer = model(messages)
            encoded = json.dumps(answer, ensure_ascii=True)
            if self.byte_count + len(encoded) <= _MAX_CHECKPOINT_BYTES:
                self.answers[digest] = encoded
                self.byte_count += len(encoded)
            return answer
        return decide


def create_app(
    scan_root: Path, *, local_paths: bool = False, model: ModelConfig | None = None,
    accounts: AccountStore | None = None, secure_cookie: bool = False, llm_only: bool = False,
    llm_groq_demo: bool = False,
) -> FastAPI:
    scan_root = scan_root.resolve()
    app = FastAPI(title="VulnTriage Agent")
    reports: OrderedDict[UUID, ScanRecord] = OrderedDict()
    reports_lock = RLock()
    checkpoints = OrderedDict()
    checkpoints_lock = RLock()

    if local_paths:
        @app.middleware("http")
        async def local_dashboard_only(request: Request, call_next):
            peer = request.client.host if request.client else None
            if peer not in {"127.0.0.1", "::1"} or request.url.hostname not in {"localhost", "127.0.0.1", "::1"}:
                return Response("Local repository access requires a loopback connection.", status_code=403)
            return await call_next(request)

    if accounts is not None:
        register_auth(app, accounts, secure_cookie=secure_cookie)

    def account_id(request: Request) -> int:
        if accounts is None:
            return 0
        user = accounts.current_user(request.cookies.get(SESSION_COOKIE))
        if user is None:
            raise HTTPException(401, "Sign in to access the scanner and reports.")
        return user.id

    def get_record(scan_id: UUID, request: Request) -> ScanRecord:
        owner_id = account_id(request)
        if accounts is not None:
            saved = accounts.saved_scan(str(scan_id), owner_id)
            if saved is None:
                raise HTTPException(404, "Scan report was not found.")
            patches = {
                key: Patch(value["strategy"], value["diff"], tuple(value["checks"]))
                for key, value in saved["patches"].items()
            }
            return ScanRecord(owner_id, Path(saved["repository"]), saved["report"], saved["digests"], patches)
        with reports_lock:
            record = reports.get(scan_id)
        if record is None or record.owner_id != owner_id:
            raise HTTPException(404, "Scan report was not found.")
        return record

    def save_record(scan_id: UUID, record: ScanRecord) -> None:
        if accounts is not None:
            accounts.save_scan(
                str(scan_id), record.owner_id, record.report["project"]["title"], record.report["generated_at"],
                {
                    "repository": str(record.repository), "report": record.report, "digests": record.digests,
                    "patches": {key: asdict(patch) for key, patch in record.patches.items()},
                },
            )
        else:
            reports[scan_id] = record
            if len(reports) > 20:
                reports.popitem(last=False)

    def get_finding(scan_id: UUID, finding_id: str, request: Request) -> tuple[ScanRecord, dict]:
        record = get_record(scan_id, request)
        finding = next((item for item in record.report["findings"] if item["id"] == finding_id), None)
        if finding is None:
            raise HTTPException(404, "Finding was not found.")
        return record, finding

    def scan_response(scan_id: UUID, report: dict) -> dict:
        return {"id": scan_id, "status": "complete", "report": protect_llm_report(report) if llm_only else report,
                "ai_enabled": model is not None and not llm_only}

    @app.get("/api/health")
    def health():
        return {"status": "ok", "scan_root_name": scan_root.name or scan_root.anchor, "local_paths": local_paths, "review_focus": llm_only}

    @app.post("/api/scan", status_code=201)
    def scan(payload: ScanRequest, request: Request):
        owner_id = account_id(request)
        if payload.focus == "quality" and not llm_only:
            raise HTTPException(400, "Code quality review requires LLM mode.")
        requested_path = payload.repository.strip()
        if requested_path.startswith(("http://", "https://", "git@", "ssh://")):
            raise HTTPException(400, "Enter the folder path of a local checkout.")
        try:
            repository = (scan_root / Path(requested_path).expanduser()).resolve()
            if requested_path.startswith("./") and (local_paths or repository.is_relative_to(scan_root)) and not repository.is_dir():
                # Recover a pasted absolute path prefixed with the old default dot.
                pasted_path = Path(requested_path[1:]).resolve()
                if local_paths or pasted_path.is_relative_to(scan_root):
                    repository = pasted_path
        except (OSError, ValueError, RuntimeError) as error:
            raise HTTPException(400, "Invalid repository path.") from error
        if not local_paths and not repository.is_relative_to(scan_root):
            raise HTTPException(400, "Choose a repository inside the configured scan root.")
        if not repository.is_dir():
            raise HTTPException(404, "Folder not found. Paste its full path or leave the field blank to scan the configured root.")

        if llm_only:
            if payload.report_policy is not None and payload.focus != "security":
                raise HTTPException(400, "Report permissions are only available in Security mode.")
            source_files = list(candidates(repository, extensions=SOURCE_EXTENSIONS))
            model_name = local_model_config()
            if llm_groq_demo:
                if local_paths or repository != scan_root:
                    raise HTTPException(403, "Groq demo can review only the configured fictional fixture.")
                if model is None:
                    raise HTTPException(503, "Groq demo is not configured. No rule scan was run.")
            elif not model_name:
                raise HTTPException(503, "Local LLM is not configured. No rule scan was run.")
            checkpoint = None
            key = None
            keep_checkpoint = False
            if llm_groq_demo and payload.all_chunks:
                key = (owner_id, repository, payload.focus, model.model)
                with checkpoints_lock:
                    now = monotonic()
                    for old_key, entry in list(checkpoints.items()):
                        if not entry.busy and entry.expires_at <= now:
                            del checkpoints[old_key]
                    checkpoint = checkpoints.get(key)
                    if checkpoint and checkpoint.busy:
                        raise HTTPException(409, "This scan is already running.")
                    if checkpoint and checkpoint.wait_until > now:
                        raise HTTPException(429, "Groq is still cooling down.", headers={
                            "Retry-After": str(ceil(checkpoint.wait_until - now)),
                            "X-Scan-Saved-Chunks": str(len(checkpoint.answers)),
                        })
                    if checkpoint is None:
                        if len(checkpoints) >= _MAX_CHECKPOINTS:
                            removable = next((k for k, entry in checkpoints.items() if not entry.busy), None)
                            if removable is None:
                                raise HTTPException(503, "Too many scans are running. Try again later.")
                            del checkpoints[removable]
                        checkpoint = ScanCheckpoint(now + _CHECKPOINT_SECONDS)
                        checkpoints[key] = checkpoint
                    checkpoint.busy = True
                    checkpoints.move_to_end(key)
            try:
                review_files = build_repository_report if payload.all_chunks else build_llm_report
                if llm_groq_demo:
                    def groq_reviewer(_):
                        client = GroqDemoModel(
                            model, max_findings=REPOSITORY_MAX_FINDINGS if payload.all_chunks else 2,
                            truncate_full_chunk=payload.all_chunks)
                        return checkpoint.review(client) if checkpoint is not None else client

                    report = review_files(repository, source_files, model.model,
                                              model_factory=groq_reviewer,
                                              provider="Groq demo", focus=payload.focus,
                                              **({"retry_short_cooldown": True} if payload.all_chunks else {}))
                    if payload.all_chunks and payload.focus == "security":
                        report = verify_report_evidence(repository, report, GroqDemoModel(model)._complete)
                elif payload.focus == "quality":
                    report = review_files(repository, source_files, model_name, focus="quality")
                else:
                    report = review_files(repository, source_files, model_name)
            except NoReadableSourceError as error:
                raise HTTPException(400, str(error)) from error
            except GroqScanError as error:
                logging.getLogger(__name__).warning("Groq review failed: provider HTTP %s", error.status)
                headers = {"Retry-After": str(error.retry_after)} if error.retry_after is not None else {}
                if checkpoint is not None and error.status == 429 and checkpoint.answers:
                    keep_checkpoint = True
                    wait = error.retry_after if error.retry_after is not None else 5
                    headers["Retry-After"] = str(wait)
                    headers["X-Scan-Saved-Chunks"] = str(len(checkpoint.answers))
                    checkpoint.wait_until = monotonic() + wait
                raise HTTPException(429 if error.status == 429 else 503, str(error), headers=headers) from error
            except (OSError, ValueError, KeyError, TypeError) as error:
                logging.getLogger(__name__).warning("Review stopped: %s", type(error).__name__)
                raise HTTPException(503, "LLM review did not complete or return valid evidence. No rule scan was run.") from error
            finally:
                if checkpoint is not None:
                    with checkpoints_lock:
                        if keep_checkpoint:
                            checkpoint.expires_at = max(monotonic(), checkpoint.wait_until) + _CHECKPOINT_SECONDS
                            checkpoint.busy = False
                        else:
                            checkpoints.pop(key, None)
            if payload.report_policy is not None:
                report["policy_review"] = audit_report_policy(repository, source_files, payload.report_policy)
            report = protect_llm_report(report)
            scan_id = uuid4()
            with reports_lock:
                save_record(scan_id, ScanRecord(owner_id, repository, report, {}))
            return scan_response(scan_id, report)

        sources = {path.relative_to(repository): source for path, source in iter_python_sources(repository)}
        paths = list(candidates(repository))
        with ThreadPoolExecutor(max_workers=1) as executor:
            ai_task = executor.submit(scan_ai, repository, paths, local_model_config())
            report = build_report(repository, sources)
            js_findings, js_status = scan_javascript(repository, paths)
            native_matches, native_status = scan_native(repository, paths)
            for item in (*js_findings, *native_matches):
                item["id"] = f"VT-{len(report['findings']) + 1:04d}"
                item["triage"] = triage(item)
                report["findings"].append(item)
                report["summary"][item["severity"]] += 1
            report["summary"]["total_findings"] = len(report["findings"])
            report["summary"]["files_scanned"] += js_status["scanned"] + sum(
                status["scanned"] for status in native_status.values()
            )
            report["findings"].sort(key=lambda finding: -finding["triage"]["score"])
            report["project"]["description"] = "Static checks and optional local AI review."
            report["coverage"] = {"detected": coverage(paths), "javascript": js_status, "native": native_status}
            report["ai_scan"] = ai_task.result()
        digests = {item["file"]: source_digest(sources[Path(item["file"])]) for item in report["findings"] if item["patch_strategies"]}
        scan_id = uuid4()
        with reports_lock:
            save_record(scan_id, ScanRecord(owner_id, repository, report, digests))
        return scan_response(scan_id, report)

    @app.get("/api/scans")
    def get_history(request: Request):
        owner_id = account_id(request)
        if accounts is not None:
            history = accounts.scan_history(owner_id)
            if llm_only:
                history = [dict(row, title=redact_report_label(row["title"])) for row in history]
            return {"scans": history}
        with reports_lock:
            return {"scans": [
                {"id": scan_id, "title": record.report["project"]["title"], "generated_at": record.report["generated_at"]}
                for scan_id, record in reversed(reports.items())
            ]}

    @app.get("/api/scan/{scan_id}")
    def get_scan(scan_id: UUID, request: Request):
        return scan_response(scan_id, get_report(scan_id, request))

    @app.get("/api/report/{scan_id}")
    def get_report(scan_id: UUID, request: Request):
        record = get_record(scan_id, request)
        with reports_lock:
            return protect_llm_report(deepcopy(record.report)) if llm_only else deepcopy(record.report)

    @app.post("/api/scan/{scan_id}/findings/{finding_id}/triage")
    def review_finding(scan_id: UUID, finding_id: str, request: Request):
        if llm_only:
            raise HTTPException(422, "This scan uses the report review flow.")
        _, finding = get_finding(scan_id, finding_id, request)
        if model is None:
            raise HTTPException(503, "Set the AI key and model to enable model reviews.")
        try:
            review = model_review(model, finding)
        except ValueError as error:
            raise HTTPException(502, str(error)) from error
        with reports_lock:
            record, finding = get_finding(scan_id, finding_id, request)
            finding["ai_review"] = review
            save_record(scan_id, record)
            return deepcopy(finding)

    @app.post("/api/scan/{scan_id}/findings/{finding_id}/patch")
    def preview_patch(scan_id: UUID, finding_id: str, payload: PatchRequest, request: Request):
        record, finding = get_finding(scan_id, finding_id, request)
        if payload.strategy not in finding["patch_strategies"]:
            raise HTTPException(422, "This finding requires manual remediation.")
        source = record.checked_source(finding)
        try:
            patch = propose_patch(source, finding, payload.strategy)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        with reports_lock:
            record, finding = get_finding(scan_id, finding_id, request)
            if record.patches.get(finding_id) != patch:
                record.patches[finding_id] = patch
                finding["patch_status"] = "validated"
                save_record(scan_id, record)
            return {
                "diff": patch.diff, "checks": patch.checks, "status": finding["patch_status"],
                "checksum": source_digest(patch.diff),
            }

    @app.post("/api/scan/{scan_id}/findings/{finding_id}/patch/approve")
    def approve_patch(scan_id: UUID, finding_id: str, payload: PatchApproval, request: Request):
        record, finding = get_finding(scan_id, finding_id, request)
        with reports_lock:
            patch = record.patches.get(finding_id)
            if patch is None or source_digest(patch.diff) != payload.checksum:
                raise HTTPException(409, "Generate and review a validated patch first.")
        record.checked_source(finding)
        with reports_lock:
            record, finding = get_finding(scan_id, finding_id, request)
            if record.patches.get(finding_id) != patch:
                raise HTTPException(409, "Patch changed. Review the latest preview before approving it.")
            finding["patch_status"] = "approved"
            save_record(scan_id, record)
            return deepcopy(finding)

    @app.get("/api/scan/{scan_id}/findings/{finding_id}/patch")
    def download_patch(scan_id: UUID, finding_id: str, request: Request):
        record, finding = get_finding(scan_id, finding_id, request)
        with reports_lock:
            patch = record.patches.get(finding_id)
            if patch is None or finding.get("patch_status") != "approved":
                raise HTTPException(409, "Approve the validated patch before downloading it.")
        record.checked_source(finding)
        return Response(patch.diff, media_type="text/plain", headers={
            "Content-Disposition": f'attachment; filename="{finding_id}.patch"',
        })

    project_directory = Path(__file__).parent
    frontend = project_directory / "frontend" / "dist"
    showcase = project_directory / "showcase" / "dist"
    dashboard_ready = frontend.is_dir()
    if dashboard_ready:
        @app.get("/app", include_in_schema=False)
        def dashboard_index():
            return RedirectResponse("/app/")

        app.mount("/app", StaticFiles(directory=frontend, html=True), name="dashboard")

    if showcase.is_dir():
        app.mount("/", StaticFiles(directory=showcase, html=True), name="showcase")
    elif dashboard_ready:
        app.add_api_route("/", dashboard_index, include_in_schema=False)

    return app


def build_report(repository: Path, sources: dict[Path, str] | None = None) -> dict:
    if sources is None:
        sources = {path.relative_to(repository): source for path, source in iter_python_sources(repository)}
    findings = []
    summary = dict.fromkeys(("critical", "high", "medium", "low"), 0)

    for location, matches in scan_sources(sources).items():
        lines = sources[location].splitlines()
        for result in matches:
            line = result["line_number"]
            severity = result["severity"].lower()
            title = result["vulnerability_type"]
            start = max(0, line - 4)
            finding = {
                "id": f"VT-{len(findings) + 1:04d}",
                "severity": severity,
                "rule": title,
                "file": location.as_posix(),
                "line": line,
                "column": result["column"],
                "cwe": result["cwe"],
                "title": title,
                "sink": result["sink"],
                "explanation": result["description"],
                "remediation": result["remediation"],
                "code": lines[start:line + 3],
                "vulnerable_line": line - start,
                "taint_trace": result.get("taint_trace", []),
                "patch_strategies": available_patches(result["sink"]) if result["single_argument"] else [],
            }
            finding["triage"] = triage(finding)
            findings.append(finding)
            summary[severity] += 1

    findings.sort(key=lambda finding: -finding["triage"]["score"])
    return {
        "project": {
            "title": repository.name or str(repository),
            "description": "Static security analysis of Python in this repository.",
        },
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {**summary, "files_scanned": len(sources), "total_findings": len(findings)},
        "findings": findings,
    }


configured_root = os.environ.get("VULNTRIAGE_SCAN_ROOT")
app = create_app(
    Path(configured_root) if configured_root else Path(__file__).parent,
    local_paths=not configured_root,
    llm_only=True,
    llm_groq_demo=os.environ.get("VULNTRIAGE_GROQ_DEMO") == "1",
    model=ModelConfig.from_env(),
    accounts=AccountStore(Path(os.environ.get(
        "VULNTRIAGE_AUTH_DB", Path(__file__).parent / ".vulntriage" / "accounts.sqlite3",
    ))),
    secure_cookie=os.environ.get("VULNTRIAGE_SECURE_COOKIE") == "1",
)
