# Suspicious — Phishing & Threat Analysis Platform

The local demo uses a Python 3.12 FastAPI backend and a React 18 + TypeScript frontend. One Uvicorn process serves the compiled UI, REST API and Socket.IO events at [http://127.0.0.1:8000](http://127.0.0.1:8000). See [interactive API documentation](http://127.0.0.1:8000/api/reference) or [the endpoint list](http://127.0.0.1:8000/api/docs).

This project credits [thalesgroup-cert/suspicious](https://github.com/thalesgroup-cert/suspicious) (Apache-2.0). See THIRD_PARTY_NOTICES.md.

## Run from the project root

Install Python 3.12, uv, Node.js and npm. In PowerShell run the following once.

~~~powershell
uv venv --python 3.12 .venv
uv pip install -r requirements.txt
npm install
npm run build
~~~

Start the server with one of these commands. The first uses the virtual environment directly on Windows. On Linux or macOS use .venv/bin/python instead.

~~~powershell
.\.venv\Scripts\python.exe -m backend
~~~

~~~powershell
npm start
~~~

Use npm run dev to rebuild the frontend and start Python. Rebuild after changing React code. Python serves frontend/dist and does not need Node.js at runtime. To change the port in PowerShell set $env:PORT = '8001' before starting. The server listens only on IPv4 loopback.

Run npm test for the offline Python API suite and npm run lint for the React type check. Tests use the default demo password and no provider keys. They run in a separate process.

## Local demo only

The default SSO button opens the seeded administrator account without a real identity check. Local login accepts admin or camila.reyes@meridian.example with the demo password suspicious. Set DEMO_SSO=false to disable the shortcut and DEMO_PASSWORD to change the shared password. Never expose this demo to a public network. The sandbox vault is shared among signed-in users. The demo has public analysis and monitoring endpoints.

Sessions, changes, uploaded files, reports, and provider settings live in memory. Restarting resets them. Run one worker. The Python server loads backend/demo.json, which contains only the original project fixtures, including the example reports and sample bytes. Existing live sessions from other processes stay separate. Export important reports before stopping an old server.

## How analysis works

- Python reads the included datasets, hash list and YARA rules in server/data. The scoring rules differ from the legacy implementation. Low evidence can produce an inconclusive result. Scores are heuristic and cannot establish safety. The metrics view uses the bundled test split.
- New Sandbox runs inspect bytes, strings, hashes, local indicators and imported JSON evidence. Profile names identify the requested environment. No uploaded file runs in a VM. Process and file events come from imported reports. A mismatched SHA-256 excludes the report from analysis. The preloaded legacy demo reports include simulated results. New runs do not synthesize a multi-agent debate, execution traces, generated detection rules or a disassembly graph.
- Windows uses the installed Windows OCR language. On other platforms install Tesseract and put it on PATH. Image analysis uses extracted text.
- Optional configuration is read from .env in the project root. Supported settings include ORG_NAME, APP_NAME, APP_VERSION, REPORT_ADDRESS, VT_API_KEY, GEMINI_API_KEY, OPENAI_API_KEY, GROQ_API_KEY, OPENROUTER_API_KEY, OLLAMA_ENABLED and OLLAMA_BASE_URL. Leave credentials unset for offline use. The IOC check with enrich=true sends the indicator to VirusTotal if configured. Explicit provider analysis sends the submitted text or OCR text to the selected service for an explanation. Provider tests contact the configured service. Local scoring remains independent.
- The TypeScript server is retained for comparison. Run npm run legacy on a free port to use it. The Python backend does not call it.

## Python modules

| Module | Responsibility |
| --- | --- |
| backend/main.py | HTTP entry point, React serving, detection, file scans and monitoring |
| backend/core.py | Demo state, request limits, sessions, roles and live events |
| backend/analysis.py | YARA, OCR, local reputation, risk scoring and test metrics |
| backend/cases.py | Submissions, rechecks, investigation, comments and dashboards |
| backend/indicators.py | Indicator search, reports, blocking and optional enrichment |
| backend/sandbox.py | Sample vault, evidence, report mappings, follow-up and export |
| backend/providers.py | Provider configuration, model listing and explanations |
