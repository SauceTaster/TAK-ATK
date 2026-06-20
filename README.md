# TAK-ATK

**A defensive, detection-first research catalog of how a TAK (Team Awareness Kit)
deployment can be *misused after an adversary already has access* — and how a
defender detects it.**

TAK-ATK is to TAK what [MITRE ATT&CK](https://attack.mitre.org/) is to enterprise
IT: an assume-breach taxonomy of post-compromise techniques, each paired with
**observable artifacts** and **conceptual detection logic**, built so blue teams
can stand up SIEM/IDS coverage for TAK misuse. It is **civilian-scope** and
**public**.

> ⚠️ **Read [`docs/ETHICS-AND-AUTHORIZATION.md`](docs/ETHICS-AND-AUTHORIZATION.md) first.**
> This is for authorized testing, defense, and research only — your own lab, or a
> system you have written permission to assess. Civilian TAK tooling and
> fabricated data only. Never against operational/production situational-awareness
> systems. The runnable lab code refuses non-private targets by default.

## The one idea everything hangs on

> **Mutual TLS authenticates the *pipe*. CoT never authenticates the *payload*.**

When a client connects to TAK Server on `8089`, its certificate proves it holds a
trusted cert. From there, the `uid`, `callsign`, affiliation, position, GeoChat
sender, deletes, and emergencies *inside* each Cursor-on-Target message are
**asserted by the sender and not bound, per message, to that certificate**. So a
single stolen or compromised client cert becomes arbitrary influence over the
shared map — ghost units, impersonation, forced deletion, false 911s, friend↔foe
flips — all in schema-valid traffic the server has no protocol reason to reject.

That is also *why it's detectable*: the lie is structured. The defense is to put a
sensor where CoT is visible and **re-impose the binding the protocol omits** —
join every event to its cert session, and reason about kinematics, rate, type
transitions, provenance, and freshness. See [`docs/COT-PRIMER.md`](docs/COT-PRIMER.md)
and [`docs/DETECTION-THEMES.md`](docs/DETECTION-THEMES.md).

## Has someone done this already?

Partly — and we cite all of it ([`docs/PRIOR-ART.md`](docs/PRIOR-ART.md)). The CoT
trust gap is in the schema and a few protocol-reversing blogs; a 2022
FreeTAKServer CVE cluster covers web-layer primitives; and the ADS-B/AIS/GNSS
spoof-**detection** literature is rich and transferable. What was missing — and
what this repo is — is the **consolidation layer**: a structured, TAK-specific,
detection-first taxonomy. Several pieces (a cert↔identity binding detector, a
CoT-validated kinematic detector, a labeled CoT corpus) appear genuinely
unpublished; those are flagged as open contributions.

## Start here

| You want to… | Go to |
|---|---|
| Understand the protocol & the trust gap | [`docs/COT-PRIMER.md`](docs/COT-PRIMER.md) |
| See the whole technique matrix | [`docs/TAXONOMY.md`](docs/TAXONOMY.md) |
| Understand the attacker model | [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) |
| Build detections | [`docs/DETECTION-THEMES.md`](docs/DETECTION-THEMES.md) + [`docs/TELEMETRY.md`](docs/TELEMETRY.md) |
| Reproduce safely in a lab | [`lab/`](lab/) |
| See what's already published | [`docs/PRIOR-ART.md`](docs/PRIOR-ART.md) |
| Run a worked detector on labeled data | [`tools/`](tools/) + [`datasets/`](datasets/) |
| Look up a term | [`docs/GLOSSARY.md`](docs/GLOSSARY.md) |
| Add a technique | [`CONTRIBUTING.md`](CONTRIBUTING.md) |

## Repository map

```text
TAK-ATK/
├── docs/        COT-PRIMER · THREAT-MODEL · TAXONOMY · DETECTION-THEMES · TELEMETRY · PRIOR-ART · GLOSSARY · ETHICS
├── techniques/  33 technique pages — TAK-<TACTIC>-NNN-<slug>/README.md
├── tools/       takatk CoT parser/normalizer · gen_corpus.py · detect_demo.py
├── datasets/    labeled synthetic CoT corpus (corpus.jsonl)
├── lab/         docker-compose lab + stdlib injector (cot_inject.py)
└── scripts/     CI validators (check_links, check_frontmatter)
```

The trust gap the whole catalog hangs on, as a picture:

```mermaid
flowchart LR
  EUD["EUD / client -- cert authenticates the CONNECTION"] -->|"CoT (uid/callsign/type/point: sender-asserted, NOT bound to cert)"| S["TAK Server (Marti)"]
  S -->|relayed as-is| O["every operator's map"]
  S -->|"federation: CA/peer trust, EUD identity stripped"| F["peer server / other org"]
  D{{"detection: re-bind each event to its cert session + physics + provenance"}} -. watches .- S
```

## The catalog (33 techniques across 9 tactics)

See [`docs/TAXONOMY.md`](docs/TAXONOMY.md) for the full matrix with summaries,
required access (P0–P4), coverage, and detectability. In brief:

- **Reconnaissance / Discovery** (`TAK-DIS`) — Marti enumeration, exposed-server discovery
- **Collection / Exfiltration** (`TAK-COL`) — passive COP listening, mission exfil, cleartext/mesh sniffing
- **Deception / Impact** (`TAK-IMP`) — UID hijack, ghost units, affiliation flips, teleporting tracks, forced deletes, fake emergencies, geofence abuse, flooding, rogue video feeds
- **Identity & Comms** (`TAK-DEC`) — callsign/UID/group impersonation, GeoChat impersonation
- **Defense Evasion** (`TAK-EVA`) — rogue client fingerprints, abusive `detail` extensions, connector downgrades
- **Persistence** (`TAK-PER`) — rogue cert issuance, malicious data packages, path-traversal RCE, forged-cookie admin, plugin/mission persistence, ACL manipulation
- **Lateral / C2** (`TAK-CMD`) — rogue relay servers, rogue federation peers, federated group-mapping abuse
- **PrivEsc / Cred Access** (`TAK-PRV`) — SQLi, stored XSS via callsign, truststore MITM
- **Stale-time & Replay** (`TAK-RPL`) — stale-CoT replay / ghost persistence

Each technique page (`techniques/<ID>-<slug>/README.md`) follows one
[template](docs/templates/TECHNIQUE-TEMPLATE.md): **Summary → Preconditions →
Attack → Observable artifacts → Detection (conceptual) → Mitigations → Notes**.
A page may be **attack-only** (detection left as an explicit exercise — a human
decides the defense), **detection-only**, or **both**; every page lists
observable artifacts regardless, so detection work always has a starting point.

## Lab quickstart

```bash
# 1. Stand up a civilian CoT broker (no DoD credentials):
pip install taky && takyctl setup && takyctl build_client lab-alpha && taky

# 2. Generate a misuse primitive against it and watch what it looks like:
cd lab/injectors
python3 cot_inject.py --no-tls --port 8088 ghost --count 5 --hostile

# 3. Capture, then port a technique page's detection logic to a query over the capture.
```

Full guide: [`lab/README.md`](lab/README.md). The injector is stdlib-only,
localhost-default, and deliberately loud.

## Scope & non-goals

**In scope:** civilian TAK (ATAK-CIV/iTAK/WinTAK-CIV, the freely-registerable TAK
Server, OpenTAKServer, FreeTAKServer, taky) and openly published information;
detection-oriented research; lab reproduction with fabricated data.

**Out of scope (PRs rejected):** classified/export-controlled/mil-SDK material;
real targeting data (coordinates, callsigns, certs, server addresses); turnkey
weapons aimed at arbitrary infrastructure; DoS/flooding-for-harm,
self-propagating code, or detection-evasion-for-harm. See
[`docs/ETHICS-AND-AUTHORIZATION.md`](docs/ETHICS-AND-AUTHORIZATION.md).

## Responsible disclosure

Protocol **design properties** (e.g. "CoT is not authenticated per message") are
documented openly here. Specific **product vulnerabilities** in TAK Server or a
client should go to the vendor / project first (TAK Product Center:
<https://tak.gov/>) — don't open a public issue here with a working exploit for an
unpatched, vendor-specific bug.

## License

- **Code** (`lab/`, `tools/`, `scripts/`) — [Apache-2.0](LICENSE).
- **Research content** (`docs/`, `techniques/`, dataset text & schema) — also
  available under [CC BY 4.0](LICENSE-docs.md).

Both carry an explicit no-warranty / no-liability disclaimer; see also
[`docs/ETHICS-AND-AUTHORIZATION.md`](docs/ETHICS-AND-AUTHORIZATION.md).

---

*TAK, ATAK, WinTAK, and iTAK are products of the TAK Product Center / U.S.
Government. This is an independent, unofficial research project and is not
affiliated with or endorsed by the TAK Product Center or any government agency.*
