# REA Offline (v0.4.0)

Open [index.html](index.html) directly in a modern browser; no account or server is needed. The same public interface can be hosted as a static website.

- Imports BIN, ELF, PRX, SPRX, SELF, FSELF, EXE, DLL, SO, Mach-O and ZIP **files** locally. Import support does not mean all formats are decodable.
- Parses supported ELF and PE structural metadata.
- Scans up to 512 MiB in 4 MiB chunks, covering executable segments for heuristic function candidates, and reads selected instruction samples from their original file offsets.
- Shows file-offset-to-virtual-address mappings when the container header provides them.
- Exports local JSON and ZIP *evidence*, not fabricated C/C++ source implementations.
- Optionally looks up the latest **public synthetic CI run** from GitHub only when you click **Check GitHub CI**. That request does not include your local files.

Limits: heuristic instruction decoder, max 6,000 function candidates and 2,500 observed strings; memory, time and browser implementation vary. The 512 MiB limit is a bound, not guaranteed complete coverage. Protected SELF payloads require authorized unpacked executables and cannot be decoded directly in static HTML. Full C++ reconstruction, SQLite analysis, Ghidra and PS4 behavioral verification remain separate server/toolchain capabilities and are not implemented by this standalone page.

The site never uploads a user-selected binary unless a user separately opens and uses a server-backed REA installation.
