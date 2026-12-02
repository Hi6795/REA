# REA private large-binary worker (experimental)

This is an **optional** workflow for a separate, dedicated **private GitHub repository**. Do not install it in public `Hi6795/REA`. It handles authorized unencrypted x86-64 ELF64 binaries up to 1 GiB using **private GitHub Release assets**, not GitHub Actions dispatch payloads.

## Setup

1. Create a **private** repository named e.g. `REA-Private-Jobs`, with GitHub Actions enabled. It can have a basic README.
2. Add this file as `.github/workflows/rea-private-large.yml` in that private repository. The workflow currently checks out the public source at `Hi6795/REA` and expects `private_runner/analysis.py` in that checkout.
3. Open REA's **Private large binary** panel, provide the *private* repository owner/name and a fine-grained token limited to this private repo with **Contents and Actions read/write**. Do not give permissions to your public repo.
4. Confirm the repository really is private and explicitly approve the upload. The website creates a private draft release, uploads the selected file as a private release asset, and dispatches the private workflow. The worker verifies SHA-256 before analysis.
5. Inspect the private GitHub Actions job and download its temporary private JSON report. The workflow cleanup job deletes the temporary draft release. Jobs are bounded: they are **not** full-game source reconstruction.

### Limits

- No permanent server and no payments required to prepare this workflow. GitHub's free private runner quota and storage limits still apply; heavy workloads can exceed them.
- **Browser CORS support for `uploads.github.com` has not been tested against an authenticated real private repository.** A browser may reject it. The UI must report this accurately and must not silently retry through a public endpoint.
- Release asset APIs permit large files but this worker intentionally caps files at 1 GiB. GitHub Actions runners have limited disk/memory; Ghidra may time out on large executables.
- The current engine expects *unencrypted little-endian x86-64 ELF64* with suitable unwind evidence. PRX/SPRX filenames are accepted only when their binary structure is supported. Encrypted SELF requires authorized unpacking before analysis.
- The upload token is highly sensitive. It exists only in browser memory during submission and should be revoked after use if exposed. No REA account exists. HTTPS is mandatory.
- This is a **private binary processing experiment**, not proof of a safe production-grade confidential service. GitHub can access hosted data; private means access-controlled, not end-to-end encrypted.