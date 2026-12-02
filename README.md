# REA — Binary Reconstruction Studio

REA is a dark, responsive browser interface and Python-backed workspace for binary inspection, function evidence and incremental C/C++ recovery.

**Status:** work in progress. The supported reconstruction backend primarily targets *decoded little-endian x86-64 ELF64*. Upload acceptance does not imply working decompilation for every filename extension. This repository **does not contain** the previously analyzed GTA V binary, the large SQLite reconstruction database, or reconstructed game code.

## Components

- `web/static/`: browser interface (dashboard, uploads, functions, evidence, exports)
- `web/server.py`: FastAPI backend, uploads, SQLite-backed jobs and source export
- `engine/`: Python binary analysis and reconstruction tools
- `tests/`, `web/tests/`: regression tests
- `web/Dockerfile`, `render.yaml`: cloud deployment configuration

The separate offline `index.html` inspector does not execute the Python/Ghidra backend. The hosted web UI requires its API server for advanced analysis.

## Development

Run with Python 3.12 or newer:

```bash
python -m pip install -r web/requirements.txt
python -m uvicorn web.server:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. An empty installation starts without the legacy database. Upload a supported ELF64 binary to initialize a separate project. See `web/README.md` for the API and limitations.

## Deployment and security

The website currently has **no login**. A public deployment permits anyone to inspect server data, upload binaries, queue resource-intensive jobs and request exports. Do not deploy valuable/private data to a public no-login service. Use an isolated host, enforce resource quotas and consider network authentication before enabling reconstruction workers for the internet.

The Render Blueprint is a configuration **proposal**, not a deployed service. Review its paid machine and disk costs before applying. Store generated databases and uploaded binaries on persistent volume storage, never in Git.

## License

REA source uses the repository's `LICENSE` file. Third-party libraries, tools and any imported binaries retain their own licenses. No proprietary game binaries are included.