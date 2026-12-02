# REA — Binary Reconstruction Studio

REA is a dark, responsive browser interface and Python-backed workspace for binary inspection, function evidence and incremental C/C++ recovery.\n\n**Free public standalone website:** https://rea-mocha.vercel.app — local files never leave the browser. The standalone source is at [`offline/index.html`](offline/index.html). Its `Check GitHub CI` control performs an optional read-only public status check, not a binary upload.

**Status:** work in progress. The supported reconstruction backend primarily targets *decoded little-endian x86-64 ELF64*. Upload acceptance does not imply working decompilation for every filename extension. This repository **does not contain** the previously analyzed GTA V binary, the large SQLite reconstruction database, or reconstructed game code.

## Components

- `web/static/`: browser interface (dashboard, uploads, functions, evidence, exports)
- `web/server.py`: FastAPI backend, uploads, SQLite-backed jobs and source export
- `engine/`: Python binary analysis and reconstruction tools
- `tests/`, `web/tests/`: regression tests
- `web/Dockerfile`, `render.yaml`: cloud deployment configuration

The standalone [`offline/index.html`](offline/index.html) inspector streams structural scans (up to 512 MiB) and samples candidates across executable ranges, but does not execute the Python/Ghidra backend. The hosted web UI requires its API server for advanced analysis.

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

## Free GitHub Actions verification

[REA Free Reconstruction CI](https://github.com/Hi6795/REA/actions/workflows/rea-free-ci.yml)
runs the engine and website tests plus a bounded analysis of a **newly compiled
synthetic ELF64** on a standard GitHub-hosted runner. Open the **Actions** tab
and use **Run workflow** to rerun it. This is not a permanent reconstruction
server and does not operate on uploaded game files or provide complete C++ source
recovery. The only workflow artifact is a small, whitelisted synthetic JSON
summary retained for one day.

Never commit proprietary game executables, personal reconstruction databases,
private recovered code, or credentials to this public repository or upload them
to public Actions artifacts.

## Verified free-runner Python / SQLite / Ghidra integration

The [REA Python SQLite Ghidra Integration workflow](https://github.com/Hi6795/REA/actions/workflows/rea-toolchain.yml) runs **real** Python 3.12, SQLite and official Ghidra 12.2 headless on a GitHub-hosted runner. It compiles a small synthetic ELF64 executable, initializes the Python reconstruction database, records instructions, checks SQLite integrity, imports the ELF into a persistent Ghidra project, and opens that project in a second headless process. [First successful integration run](https://github.com/Hi6795/REA/actions/runs/46831414487) observed four SQLite function records, 46 instruction records, 14 Ghidra functions and 37 memory blocks after reopening.

The workflow publishes only a small synthetic-only status report (one-day retention), never private binaries or source archives. **This does not attach the web frontend to a long-lived server.** The public Vercel website performs offline browser inspection; Python/SQLite/Ghidra execute on demand within GitHub Actions, and GitHub-hosted runners are ephemeral. No permanent backend, Ghidra repairs, PS4 runtime testing, or full-game C++ recovery has been verified.

## Experimental private full-size upload bridge (REA v0.4.2)

The [public REA site](https://rea-mocha.vercel.app) now shows a **Private large-binary analysis** panel. It requires a **separate private GitHub repository**, not public `Hi6795/REA`. The panel checks repo privacy, computes SHA-256 in 4 MiB browser chunks, and attempts to transfer authorized x86-64 ELF64 files to a private GitHub draft Release. The private Actions template is at [`private_runner/workflow.yml`](private_runner/workflow.yml); [setup and limitations](PRIVATE_LARGE_UPLOAD.md). The worker verifies file hashes, runs bounded Python/SQLite/Ghidra analysis and removes temporary release data after the job. **The browser upload and actual private workflow have not been end-to-end tested with a private repo yet; CORS and runner limits may block them.** Neither full-game reconstruction nor PS4 behavioral equivalence is claimed.
