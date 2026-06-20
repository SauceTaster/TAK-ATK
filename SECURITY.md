# Security Policy

## What this repo is

TAK-ATK is **defensive research**. It documents *protocol-design properties* of the
TAK/CoT ecosystem (e.g. "CoT carries no per-message authentication of the asserted
identity") so defenders can build detections. Those design facts are public and in
scope to discuss openly here.

## Reporting a real product vulnerability

If you discover a **specific, unpatched vulnerability** in a TAK product or
ecosystem project (TAK Server, ATAK/iTAK/WinTAK, OpenTAKServer, FreeTAKServer,
taky, …) — as opposed to a documented protocol-design property — report it to that
**vendor/project first**, not as a public issue here:

- TAK Product Center: <https://tak.gov/>
- The project's own `SECURITY.md` / security advisory process.

Please do **not** open a public issue or PR here containing a working exploit for
an unpatched, vendor-specific bug. Coordinated disclosure protects operators.

## Reporting a problem with this repository

For issues with TAK-ATK itself — a factual error, a leaked/real value that slipped
past review, an example that is too operational, or a broken tool — open an issue,
or for anything sensitive, contact the maintainers privately before filing publicly.

## Scope reminder

Everything here is civilian-scope and for authorized testing/defense only. See
[`docs/ETHICS-AND-AUTHORIZATION.md`](docs/ETHICS-AND-AUTHORIZATION.md).
