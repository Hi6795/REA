# REA v0.4.2 — private full-size binary upload bridge (experimental)

The standalone public REA website now has an optional **Private large-binary analysis** panel under **Binary Files**. This panel does **not** upload to the public REA repository. It requires a separate private GitHub repository, verifies it is private, and requests a fine-grained GitHub token for that repository only.

### Workflow

1. Open the public website, then **Binary Files → Private large-binary analysis**.
2. Supply your dedicated private repo (`OWNER/REPO`), an appropriately scoped GitHub token, and an **authorized, unencrypted x86-64 ELF64** binary (up to **1 GiB**, within runner limits).
3. The browser checks repository visibility, streams SHA-256 calculation using 4 MiB file slices, creates a **draft private release**, and attempts a direct upload to `uploads.github.com` with progress reporting.
4. It dispatches the installed private GitHub Actions workflow with the asset ID, SHA-256, filename and byte count — not with binary contents embedded in workflow inputs.
5. The private worker streams the asset and verifies its SHA-256, runs a **bounded** Python/SQLite reconstruction pass, and attempts Ghidra import/save/reopen.
6. The private workflow uploads a **JSON summary only**, retained for one day, and a separate permissions-isolated cleanup job deletes the temporary private draft release. Read the report from your private repository's Actions tab.

### Installation

Create a new **private** GitHub repository (e.g. `REA-Private-Jobs`). Copy [`private_runner/workflow.yml`](private_runner/workflow.yml) to its `.github/workflows/rea-private-large.yml` path. This template is deliberately not activated in the **public** REA repository. Then visit the REA website and use the new panel.

### Honest limitations

- **The browser upload to `uploads.github.com` is not verified** without access to a real authenticated private repository. Browser CORS rules might block it. If so, the UI fails and no silent public fallback is used. Any leftover draft release must be deleted manually.
- The public website itself runs no Python/Ghidra. Those tools run only on the private workflow's GitHub-hosted ephemeral worker.
- Full C++/game reconstruction and PS4 execution equivalence are **not** proven. The current Python engine analyzes a limited number of function ranges; Ghidra may time out or reject protected binaries.
- Private GitHub repositories have included usage quotas on eligible plans, **not unlimited free computing or storage**. Do not add a payment method or exceed available included capacity if you cannot pay.
- The worker does not **execute** the uploaded binary; it only statically analyzes it. Inputs are untrusted and sandboxing is limited by GitHub-hosted runner boundaries.
- No login to REA is required, but the GitHub authorization token is required for private uploads and must be protected. Private GitHub storage is not end-to-end encrypted from GitHub.
- No full-size private job was submitted or tested in this release. Only unit tests, JS syntax checks and mocked upload/dispatch logic were available.

### What is actually tested

- Streamed SHA-256 against Node Crypto across multiple boundaries and a 1 MiB buffer.
- Server-side file name/UUID/repo validations and download integrity using isolated mocks.
- Unsupported data is rejected before invoking the analysis engine.
- Separation of the read-only analysis job from write-enabled cleanup job.
- Browser HTML scripts pass syntax validation. An authenticated browser/CORS test is still needed.