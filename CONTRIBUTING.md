# Contributing to TAK-ATK

Thanks for helping build a defender-useful map of TAK misuse. Before anything
else, read [`docs/ETHICS-AND-AUTHORIZATION.md`](docs/ETHICS-AND-AUTHORIZATION.md)
— contributions that cross those lines will be declined.

## What a good contribution looks like

A technique entry that **a defender can act on**. Concretely:

- It names the **observable artifacts** (wire / log / state) even if it leaves
  the finished detection as an exercise.
- It is **civilian-reproducible** — anyone can stand up the lab in [`/lab`](lab/)
  and follow along without DoD credentials, classified data, or export-controlled
  SDKs.
- It uses **fabricated, lab-only values** in every example (no real coordinates
  near real operations, no real callsigns, UIDs, certs, or server addresses).

A technique may be **attack-only**, **detection-only**, or **both** — set the
`coverage` field in the frontmatter accordingly. Attack-only entries must still
list observable artifacts so the detection work has a starting point.

## How to add a technique

1. Pick an ID. Prefixes follow the tactic (see [`docs/TAXONOMY.md`](docs/TAXONOMY.md)):
   `TAK-DEC` (Deception), `TAK-IMP` (Impact), `TAK-COL` (Collection),
   `TAK-DIS` (Discovery), `TAK-EVA` (Defense Evasion), `TAK-PER` (Persistence),
   `TAK-CMD` (Lateral Movement / C2), `TAK-PRV` (PrivEsc / Credential Access),
   `TAK-RPL` (Stale-time & Replay). Use the next free number, e.g. `TAK-DEC-007`.
2. Copy [`docs/templates/TECHNIQUE-TEMPLATE.md`](docs/templates/TECHNIQUE-TEMPLATE.md)
   to `techniques/<ID>-<short-slug>/README.md`.
3. Fill in the frontmatter **completely and honestly** — the index is generated
   from it, so `status`, `coverage`, `position`, and `detectability` matter.
4. If you include a PoC, put it in `techniques/<ID>-<slug>/poc/` and make it
   **point at the local lab by default** (`localhost`, or an address read from
   an env var with no default that reaches the internet). Add a one-line header
   comment: `# Lab use only. See docs/ETHICS-AND-AUTHORIZATION.md`.
5. Add the technique to the matrix in [`docs/TAXONOMY.md`](docs/TAXONOMY.md) and
   the root [`README.md`](README.md) index.

## Style

- Lead with **effect**, then mechanism. Defenders care what the map *did*.
- Prefer **conceptual / pseudocode** detection logic over product-specific rule
  syntax (portability over copy-paste). One worked SPL/EQL example is fine as
  illustration, but the canonical form is pseudocode.
- Cite sources. If a technique is already in the literature, link it in
  `references` — we credit prior art (see [`docs/PRIOR-ART.md`](docs/PRIOR-ART.md)).

## What will get a PR rejected

- Targeting, addresses, certs, or identities from any real/operational system.
- Turnkey tooling designed to be aimed at arbitrary infrastructure.
- DoS/flooding, self-propagating code, destructive payloads, or techniques whose
  only value is evading defenders.
- Classified, export-controlled, or mil-SDK-derived material.
