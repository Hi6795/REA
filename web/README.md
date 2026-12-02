# REA — Web Console v0.3.4 (no login)

A personal, single-user browser interface backed by the existing REA v0.2.2 SQLite evidence and Python reconstruction engine. No account, password, sign-in form, owner cookie or `RF_ACCESS_TOKEN` is required.

Open the server address directly to use Overview, Function Explorer, Binary Files, Analysis Jobs, Evidence & Reports and Export Center. The tool supports hashed uploads, recovered C++ viewing, bounded reconstruction jobs, job logs, and ZIP exports. Existing reconstruction evidence is preserved by the deployment boot script.

## Security boundary: network reachability

**Anyone who can reach the web service can access the reconstruction data, upload binaries, run jobs and download ZIP exports.** Removing the login is safe for personal use only if access is restricted outside the application. Keep it bound to loopback (`127.0.0.1`) for a local machine, or place it behind a private VPN/network gateway for Android-to-server access. A private Git repository does not make a publicly hosted website private.

`web/docker-compose.yml` binds port `8000` to localhost by default. The included Render Blueprint, if separately deployed as a *public* web service, has **no authentication**: it needs a separate private-access gateway or other appropriate network isolation before being used for private binaries. It is **not deployed automatically**.

## Developer run (optional)

```bash
python engine/restore_database.py --project .
python -m pip install -r web/requirements.txt
uvicorn web.server:app --host 127.0.0.1 --port 8000
python -m unittest discover -s tests -v
python -m unittest discover -s web/tests -v
```

For remote deployment and persistence, see [`DEPLOYMENT_GUIDE.md`](DEPLOYMENT_GUIDE.md). The site does not prove full-game reconstruction, Ghidra persistence, or PS4 runtime behavioral equivalence.