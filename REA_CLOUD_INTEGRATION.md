# REA public browser-to-GitHub cloud bridge

REA's static website is hosted publicly. It performs inspection locally by default. Its **Binary Files → Cloud analysis** section can submit a deliberately PUBLIC, non-sensitive **x86-64 ELF64** test executable up to **24 KiB** to a GitHub Actions job.

## How it works

1. Import a *public test* ELF64 using the standard REA binary picker. Its local inspection is independent of GitHub.
2. Open **Binary Files → Cloud analysis**. Confirm the file is under 24 KiB and was not obtained from a proprietary game or private project.
3. Create a GitHub fine-grained personal access token (PAT) restricted to `Hi6795/REA`, with **Actions: Read and write**. Paste it in the cloud panel. This is a GitHub credential for dispatch, **not** a REA login. It is held only in the page's memory and cleared after the submission attempt.
4. Check the public disclosure acknowledgment, then click **Run Python + SQLite + Ghidra on GitHub**. GitHub's official API receives the executable bytes as workflow dispatch inputs. The REA/Vercel server does not receive the file.
5. GitHub Actions installs LLVM and official Ghidra 12.2; a read-only analysis job runs REA's Python evidence engine against the test executable, writes a temporary SQLite database, and uses two Ghidra headless processes to import/save/reopen the executable. A separately permissioned publishing job commits a short, public JSON summary in `cloud-results/<job_id>.json`.
6. REA polls for that JSON and shows the actual statuses and metrics. Download the public workflow logs if a stage fails.

## Safety and explicit limits

- **This is NOT private storage.** Workflow dispatch inputs, associated metadata, and published results belong to a PUBLIC repository. Do not submit personal or proprietary data, PS4 game executables, secrets, or production binaries. Tokens are not logged or stored by REA, but any third-party site holding a token carries risk; verify the actual site and repository source before entering one.
- **24 KiB maximum.** GitHub's workflow-dispatch payload limit is not suited to large binaries (e.g. `eboot.bin` files). This is a proof of the real browser→worker→result integration, not a full-game upload service.
- **Only little-endian x86-64 ELF64 is analyzed** in the current cloud workflow. Import support for PRX/SPRX, SELF, PE, Mach-O and raw BIN is broader than actual reconstruction support; encrypted SELF payloads and other unsupported formats are rejected or marked unresolved.
- The worker uses disposable GitHub-hosted Linux runners. SQLite and Ghidra project data are temporary; a redacted summary is kept in the public repo. It does not restore the user's 1.4 GB legacy SQLite database or run full-game analysis.
- It does **not** produce guaranteed reconstructed C++, test Ghidra reference repair persistence, or verify PS4 runtime behavior.
- The browser needs HTTPS and a token authorized to dispatch GitHub Actions. Public CI usage is subject to GitHub's terms and resource limits. The operator must not use this as a general hosted binary-analysis service for third parties.
- A *private* workflow for larger authorized binaries would require private storage, securely scoped credentials, and resource budgeting. This public bridge must not be silently repurposed for that.

## Engineering validation

- Run `python -m pytest -q tests web/tests` (includes cloud input and path safety unit tests).
- Run `node tools/verify_offline_html.mjs` to check inline JS and safe inspection invariants.
- Push to `main` to trigger `.github/workflows/rea-browser-job.yml` self-test using a newly compiled synthetic ELF. This does not dispatch an actual user's file. Check the self-test run's Python/SQLite/Ghidra statuses.
- User-facing dispatch requires manual GitHub token and explicit consent. Success of the synthetic self-test does not prove real browser credential/CORS behavior for every device.