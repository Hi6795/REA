# REA v0.3.4 — No-login deployment guide

The project owner can use REA from an Android or Windows browser without installing Linux or macOS. A hosted persistent x86-64 backend runs SQLite, Python reconstruction and ZIP export jobs.

## Important: no account means no application access control

The `/` page, static assets, and `/api/*` routes are accessible to **every network client** that can reach the server. There is no `RF_ACCESS_TOKEN`, sign-in page, session cookie, or registered account. Cross-origin browser mutations are rejected, but this does **not** authenticate network clients. The private Git repository is unrelated to website access protection.

**To keep it personal-use-only**, host behind a private VPN/private-network gateway that your Android device can access. You can also run locally bound to `127.0.0.1`. Do not deploy this no-login build on an unrestricted public `*.onrender.com` address containing private game data. If you choose a public Render web service anyway, that URL is not private.

## Persistent Docker deployment

1. Keep the source and existing data in a private repository/storage; the archive includes large databases that may exceed ordinary Git hosting limits.
2. Supply the included `render.yaml` (for an intentionally public web service) or use another long-lived Docker host behind private network access. **The provided Render Blueprint is a template, not a private deployment.**
3. Check compute/storage pricing and privacy configuration before creating a service. The template specifies a persistent 10 GB disk, one instance, and an `/healthz` readiness endpoint.
4. Deploy the persistent container with `/var/forge` mounted. `web/start.sh` seeds/restores the versioned project without replacing previously generated source or SQLite evidence.
5. Browse to the private-network address; the dashboard opens immediately without login. Upload the matching decoded eboot.bin to run analysis jobs requiring original binary bytes.
6. Use Export Center to build and download reconstructed source ZIPs; retain backups of persistent storage.

`web/docker-compose.yml` binds port `8000` to `127.0.0.1` by default, so it is not remotely reachable unless a private tunnel/proxy is configured. Avoid sharing the full project archive publicly. No deployment or hosting charge was triggered by generating these files.

## Boundaries

The backend has a persistent job queue, real SQLite function browsing and evidence-backed source exports. Full-game original-source recovery, Ghidra persistence, and PS4 console execution equivalence remain incomplete/unverified. The app never directly executes uploaded game binaries.