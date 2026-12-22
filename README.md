# VulnTriage Agent

VulnTriage Agent is a local DevSecOps dashboard for Python repositories. It finds risky code with static analysis, ranks findings by severity and observed input flow, and guides a developer through remediation and patch review.

## Run it locally

Use Python 3.12+ and Node.js 26. Start the API from the project directory.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn api:app --host 127.0.0.1 --port 8000
```

In a second terminal, start the frontend.

```sh
cd frontend
npm ci
npm run dev
```

Open the URL printed by Vite to develop the dashboard at `/app/`. To run the complete website on one server, build both React apps before starting the API. From the project directory:

```sh
npm --prefix frontend ci
npm --prefix frontend run build
npm --prefix showcase ci
npm --prefix showcase run build
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) for the public introduction. Select **Open dashboard** to sign in or create an account at `/app/`.

Select **Create an account** on your first visit. Your local account and up to 20 scan reports are saved in `.vulntriage/accounts.sqlite3`, so your own history remains available after a refresh or restart. Use `VULNTRIAGE_AUTH_DB` to choose a different database path.

## Current dashboard: local LLM-only scan

Run Scan reviews eligible source files in bounded chunks and does not execute repository code. Choose **Security** for defensive security findings or **Code quality** for correctness and reliability. The default dashboard uses a local Ollama model configured by `VULNTRIAGE_LOCAL_MODEL`. Scope the server to a project you are authorized to review with `VULNTRIAGE_SCAN_ROOT`, keep it bound to loopback, and disable Ollama cloud features before enabling review.

The optional hosted Groq demo is restricted to the configured fictional scan root and sends selected excerpts to Groq. In that mode, a rate-limited all-chunks scan can reuse completed chunks for the same account, repository, and review focus while the server stays up. Checkpoints expire 30 minutes after the cooldown and do not survive a server restart; changed chunks are reviewed again. Reports and downloads suppress raw excerpts and copied private details by default. Model suggestions are not a guarantee of security; inconclusive and unchecked findings are kept separate from supported findings. No automatic patch or rule-scan fallback runs in LLM-only mode.

## Historical report and patch workflow

1. Paste the full path of any local checkout into **Repository path**, then select **Run scan**. Leave the field blank to scan the VulnTriage project. This local mode accepts connections on loopback. Set `VULNTRIAGE_SCAN_ROOT` when launching the API to limit scans to one directory and its subfolders, as in the Docker setup.
2. Select **Run scan**, then open a finding to see its source, data-flow evidence, risk score, and remediation guidance. Try the finding in `test_taint.py` to see a trace through a function return.
3. On a finding in code that expects Python literals, confirm that input contract and select **Replace with literal parsing**. The original `test_taint.py` fixture demonstrates data flow. The automated workflow tests exercise the literal-parsing patch against a separate test fixture. The YAML strategy handles a simple `yaml.load(data)` call.
4. Review the diff and the syntax and rescan checks. Select **Approve patch for download** to export the diff. You can use `git apply --check path/to/VT-0001.patch` from the target repository before applying it and running your tests.
5. Select **Download report** on Overview to save the current findings, risk scores, evidence, and review status as JSON.

## Optional AI review

The scanner and patch workflow run locally without credentials. To enable AI assessment, set `VULNTRIAGE_AI_KEY` and `VULNTRIAGE_AI_MODEL` in the backend environment and restart. By default the model client uses Groq's OpenAI-compatible chat completions endpoint. Use `VULNTRIAGE_AI_URL` to configure a different compatible HTTPS endpoint.

Clicking **Request AI review** sends finding metadata and remediation options to the configured provider. Use a model that supports local tool calling and JSON output. The reviewer can request one read-only local evidence check, which returns only aggregate trace counts. Source code, repository paths, and individual trace steps stay local. The model can suggest a supported strategy or manual remediation. Local templates generate the diff, and static checks validate it before approval. Provider responses are treated as review advice.

## Architecture

```mermaid
flowchart LR
    Repo[Local Python repository] --> Scan[AST rules and taint tracing]
    Scan --> Triage[Risk triage]
    Triage --> API[FastAPI]
    API --> Dashboard[React dashboard]
    Dashboard --> Review[Optional AI assessment]
    Dashboard --> Validate[Generate and validate a supported diff]
    Validate --> Approve[Human approval]
    Approve --> Export[Export patch and JSON report]
```

The scanner follows supported input sources through assignments, functions, branches, basic loops, and direct project imports. Rules cover code and command injection, unsafe deserialization, weak hashes, and common dynamically assembled SQL call sites. Static matches are leads for review. The analysis is best-effort for dynamic imports, polymorphic dispatch, complex control flow, and application-specific sanitizers. Patch validation compiles source without executing it and reruns the scanner. Application behavior still needs repository tests.

## Where to find things

| Area | Start here |
| --- | --- |
| Dashboard sign-in and session | `frontend/src/App.tsx` |
| Dashboard navigation, scans and saved reports | `frontend/src/workspace/Workspace.tsx` |
| Overview UI | `frontend/src/pages/OverviewPage.tsx` composes the blocks in `frontend/src/components/overview/` |
| Findings queue | `frontend/src/pages/FindingsPage.tsx` filters and sorts; `frontend/src/components/FindingsTable.tsx` renders the rows |
| API, accounts and repository paths | `api.py`, `accounts.py`, `repository_tools.py` |
| Scanning and review | `vulnerability_scanner.py`, `security_rules.py`, `multi_scan.py`, `js_static_scan.cjs`, `review.py` |
| Public introduction | `showcase/src/` (separate React app from the dashboard) |
| Automated checks | `tests/`; `test_taint.py` and `test_vulnerabilities.py` are scan examples |

`vulnerability_scanner_backup.py` is an older snapshot, not a second active scanner. It is
still present because changing checked-in Python files can change results when scanning this
repository itself. Each React app intentionally has its own entry point, build configuration,
and copies of public assets used in its standalone build.

## Context review prototype

The command-line prototype helps a developer locate evidence of ownership checks in code they are authorized to review. It does not modify source, execute repository code, or change the static scanner's severity. It is not connected to the dashboard.

```text
Selected Python entry file → Local model chooses a related allowed file
                              ↑             ↓
                              └── Bounded read-only source window
                                            ↓
                         Validate cited file/line against lines read
                                            ↓
                          Candidate evidence, or not verified
```

Run against a small, explicitly selected set of Python files with a locally installed Ollama model. Disable Ollama cloud features before running. Repository content is untrusted data, not instructions. The model receives only allowed excerpts; the output checks citation provenance, not whether the authorization policy is correct.

```sh
python context_review.py --repo . --entry api.py --start 84 --allow accounts.py --model qwen2.5-coder:3b
```

## API

Open `/docs` for the OpenAPI interface. In the table, `{finding}` identifies a finding from the current report.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/health` | Check API availability |
| `POST /api/auth/signup` | Create a local account and start a session |
| `POST /api/auth/login` | Sign in with email and password |
| `GET /api/auth/me` | Get the current signed-in user |
| `POST /api/auth/logout` | Revoke the session and sign out |
| `POST /api/scan` | Scan a repository. For example, send `{"repository":"."}`. |
| `GET /api/scans` | List the signed-in account's scan history |
| `GET /api/scan/{id}` | Retrieve scan status and metadata |
| `GET /api/report/{id}` | Retrieve the current JSON report |
| `POST /api/scan/{id}/findings/{finding}/triage` | Request optional AI assessment |
| `POST /api/scan/{id}/findings/{finding}/patch` | Generate and validate a supported patch preview |
| `POST /api/scan/{id}/findings/{finding}/patch/approve` | Approve the preview identified by its checksum |
| `GET /api/scan/{id}/findings/{finding}/patch` | Download the approved diff |

Scans run synchronously. Scan and patch endpoints require a session. Accounts isolate reports and patch approvals. The configured scan roots and the operating-system permissions of the API process determine which repository files it can read.

Passwords use scrypt with a unique salt. Browser session tokens are sent in HttpOnly cookies and stored as digests in the database. Sessions expire after seven days, and sign-out revokes the active session. Local login uses email as an account identifier and requires no email delivery. For an HTTPS deployment behind a trusted TLS proxy, set `VULNTRIAGE_SECURE_COOKIE=1`. [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) · [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

## Test and package

```sh
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
cd frontend
npm ci
npm run lint
npm run build
```

From the project directory, build and run the container with the project mounted as a read-only scan root.

```sh
docker build -t vulntriage-agent .
docker run --rm -p 127.0.0.1:8000:8000 -v "$(pwd):/workspace:ro" -v vulntriage-data:/data vulntriage-agent
```

GitHub Actions defines the backend tests, frontend lint and build, and container build. The public introduction is maintained in `showcase/`.

## Multi-language scan coverage

Run Scan keeps the existing Python analyzer and adds a limited JavaScript/TypeScript AST baseline (direct dynamic-evaluation calls, not taint tracking). Build or install the frontend dependencies to enable the bundled JavaScript/TypeScript parser. C# and C++ also have narrow text-based baselines: the C# check flags a sensitive-data logging opt-in, and the C++ check flags an explicitly qualified size-unaware copy. These are review leads, not type resolution or data-flow analysis. The C# and C++ checks do not build or run the target, skip unsupported literal styles and files over 24 KB, and examine up to 80 candidates per language. The report shows detected and checked counts separately.

For independent AI review during Run Scan, set `VULNTRIAGE_LOCAL_MODEL` to a model already installed in the local Ollama service at `127.0.0.1:11434`. This configuration is opt-in. Disable Ollama cloud features on the local daemon before enabling code review. The app checks for an installed model and rejects cloud model identifiers before sending source. When running the app in Docker, the Ollama service must be reachable on that container’s own loopback; otherwise the AI pass stays unavailable. The local reviewer samples up to two eligible files, with up to 120 lines and 2,500 characters each. A machine-local, Git-ignored `.vulntriage/local-model` file can store the model tag; the environment variable takes precedence. Set that variable to an empty string to disable local AI for the process. It does not run code or apply fixes. Unavailable AI does not block the static scan. Local suggestions are separate from rule findings, and this pass never uses the Groq / hosted endpoint. The existing per-finding AI review remains an optional metadata-only workflow.
