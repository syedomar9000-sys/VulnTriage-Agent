"""Risk triage, optional model review, and deterministic patch validation."""

import ast
from collections import Counter
from dataclasses import dataclass
from difflib import unified_diff
from hashlib import sha256
from http.client import HTTPSConnection, HTTPException as HTTPClientError
import json
import os
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, ValidationError

from security_rules import import_bindings, resolve_name
from vulnerability_scanner import detect_vulnerabilities

PatchStrategy = Literal["literal_eval", "yaml_safe_load"]


def triage(finding: dict) -> dict:
    base = {"critical": 90, "high": 65, "medium": 45, "low": 20}[finding["severity"]]
    traced = bool(finding["taint_trace"])
    return {
        "score": min(100, base + (20 if traced else 0)),
        "confidence": "traced" if traced else "rule match",
        "recommendation": finding["remediation"],
    }


def available_patches(sink: str) -> list[PatchStrategy]:
    if sink in {"eval", "builtins.eval"}:
        return ["literal_eval"]
    if sink == "yaml.load":
        return ["yaml_safe_load"]
    return []


class ModelReview(BaseModel):
    assessment: str = Field(min_length=1, max_length=1000)
    verification: str = Field(min_length=1, max_length=1000)
    priority: Literal["immediate", "soon", "routine"]
    patch_strategy: Literal["literal_eval", "yaml_safe_load", "manual"]


@dataclass(frozen=True)
class ModelConfig:
    url: str
    model: str
    key: str

    @classmethod
    def from_env(cls):
        key = os.environ.get("VULNTRIAGE_AI_KEY")
        model = os.environ.get("VULNTRIAGE_AI_MODEL")
        if key and model:
            url = os.environ.get("VULNTRIAGE_AI_URL", "https://api.groq.com/openai/v1/chat/completions")
            return cls(url, model, key)


REVIEW_EVIDENCE_TOOL = {
    "type": "function",
    "function": {
        "name": "get_evidence_summary",
        "description": "Read local static-analysis evidence counts for this finding only; no code or filenames.",
        "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
    },
}


def _review_completion(config: ModelConfig, messages: list[dict], *, allow_tool: bool) -> dict:
    endpoint = urlsplit(config.url)
    if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password:
        raise ValueError("The model endpoint must be an HTTPS URL.")
    payload = {"model": config.model, "messages": messages}
    if allow_tool:
        payload.update(tools=[REVIEW_EVIDENCE_TOOL], tool_choice="auto")
    else:
        payload["response_format"] = {"type": "json_object"}
    connection = HTTPSConnection(endpoint.hostname, endpoint.port or 443, timeout=12)
    try:
        target = endpoint.path or "/"
        if endpoint.query:
            target += "?" + endpoint.query
        connection.request("POST", target, json.dumps(payload).encode(), {
            "Authorization": f"Bearer {config.key}",
            "Content-Type": "application/json",
        })
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("The model provider rejected the review request.")
        message = json.loads(response.read(64 * 1024))["choices"][0]["message"]
        if not isinstance(message, dict):
            raise ValueError("The model returned an invalid review message.")
        return message
    except (OSError, HTTPClientError, KeyError, IndexError, TypeError) as error:
        raise ValueError("The model could not return a valid security review.") from error
    finally:
        connection.close()


def _evidence_summary(finding: dict) -> dict:
    steps = Counter(step.get("kind") for step in finding.get("taint_trace", []))
    return {
        "source_steps": steps["source"],
        "assignment_steps": steps["assignment"],
        "return_steps": steps["return"],
        "sink_steps": steps["sink"],
        "scope": "static analysis only; no runtime behavior was verified",
    }


def model_review(config: ModelConfig, finding: dict) -> dict:
    facts = {
        "rule": finding["rule"],
        "severity": finding["severity"],
        "cwe": finding["cwe"],
        "evidence": finding["triage"]["confidence"],
        "score": finding["triage"]["score"],
        "remediation": finding["remediation"],
        "patch_strategies": finding["patch_strategies"],
    }
    messages = [
        {"role": "system", "content": (
            "Review one defensive Python scanner finding. If useful, call the evidence tool once. "
            "Use only supplied metadata. No tool output or rule match proves exploitability or safety. "
            "If evidence is missing or the tool fails, say what remains uncertain in the assessment. "
            "Give remediation and safe verification advice only, without exploit steps, payloads, "
            "or source code. Return a JSON object with assessment, verification, priority "
            "(immediate, soon, routine), and patch_strategy (one supplied strategy or manual)."
        )},
        {"role": "user", "content": json.dumps(facts)},
    ]
    first = _review_completion(config, messages, allow_tool=True)
    tool_calls = first.get("tool_calls")
    message = first
    if tool_calls:
        if not isinstance(tool_calls, list) or len(tool_calls) != 1:
            raise ValueError("The reviewer may request only one evidence check.")
        call = tool_calls[0]
        try:
            call_id = call["id"]
            function = call["function"]
            if (not isinstance(call_id, str) or not call_id or len(call_id) > 128
                    or call["type"] != "function"
                    or function["name"] != "get_evidence_summary"
                    or json.loads(function["arguments"]) != {}):
                raise ValueError
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError("The reviewer requested an unsupported evidence check.") from error
        try:
            evidence = _evidence_summary(finding)
        except (TypeError, AttributeError):
            evidence = {"status": "unavailable"}
        messages += [
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": call_id, "type": "function",
                "function": {"name": "get_evidence_summary", "arguments": "{}"},
            }]},
            {"role": "tool", "tool_call_id": call_id, "content": json.dumps(evidence)},
        ]
        message = _review_completion(config, messages, allow_tool=False)
        if message.get("tool_calls"):
            raise ValueError("The reviewer cannot request further evidence checks.")
    try:
        result = ModelReview.model_validate_json(message["content"])
    except (KeyError, TypeError, ValidationError) as error:
        raise ValueError("The model could not return a valid security review.") from error
    if result.patch_strategy not in facts["patch_strategies"]:
        result.patch_strategy = "manual"
    return result.model_dump()


def source_digest(source: str) -> str:
    return sha256(source.encode()).hexdigest()


@dataclass(frozen=True)
class Patch:
    strategy: PatchStrategy
    diff: str
    checks: tuple[str, ...]


def propose_patch(source: str, finding: dict, strategy: PatchStrategy) -> Patch:
    path = finding["file"]
    if any(not char.isprintable() for char in path):
        raise ValueError("This source path cannot be represented safely in a patch.")
    if strategy not in available_patches(finding["sink"]):
        raise ValueError("This finding requires manual remediation.")

    tree = ast.parse(source)
    bindings = import_bindings(tree)
    call = next((
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and node.lineno == finding["line"]
        and node.col_offset == finding["column"] and resolve_name(node.func, bindings) == finding["sink"]
    ), None)
    if call is None or len(call.args) != 1 or call.keywords or isinstance(call.args[0], ast.Starred):
        raise ValueError("The patch requires a call with exactly one explicit argument.")

    module, attribute = ("ast", "literal_eval") if strategy == "literal_eval" else ("yaml", "safe_load")
    alias = "_vulntriage_" + module
    while alias in source:
        alias += "_"
    lines = source.splitlines(keepends=True)

    def offset(line: int, column: int) -> int:
        prefix = lines[line - 1].encode()[:column].decode()
        return sum(map(len, lines[:line - 1])) + len(prefix)

    function = call.func
    start = offset(function.lineno, function.col_offset)
    end = offset(function.end_lineno, function.end_col_offset)
    edited = source[:start] + f"{alias}.{attribute}" + source[end:]

    # Insert before the first statement, after leading comments, a module
    # docstring, and any future imports.
    insert_at = tree.body[0].lineno - 1
    for index, statement in enumerate(tree.body):
        docstring = index == 0 and isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str)
        future = isinstance(statement, ast.ImportFrom) and statement.module == "__future__"
        if not (docstring or future):
            break
        insert_at = statement.end_lineno

    edited_lines = edited.splitlines(keepends=True)
    edited_lines.insert(insert_at, f"import {module} as {alias}\n")
    edited = "".join(edited_lines)
    try:
        compile(edited, path, "exec")
    except SyntaxError as error:
        raise ValueError("The suggested change did not pass the syntax check.") from error

    before = Counter(match["sink"] for match in detect_vulnerabilities(source, Path(path)))
    after = Counter(match["sink"] for match in detect_vulnerabilities(edited, Path(path)))
    expected = before.copy()
    expected[finding["sink"]] -= 1
    if after != expected:
        raise ValueError("The rescan did not remove exactly the selected finding.")

    diff_lines = unified_diff(lines, edited.splitlines(keepends=True), "a/" + path, "b/" + path)
    diff = "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in diff_lines)
    return Patch(strategy, diff, ("Python syntax passed", "Rescan removed the selected rule match and added none"))
