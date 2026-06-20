# Prior Art — what already exists, and the gaps this repo fills

> **Short answer to "surely someone has done this":** the *underlying knowledge*
> exists and is largely public, but **almost none of it is packaged as
> TAK-specific, assume-breach, detection-first content.** The CoT trust gap is
> documented in the schema and a handful of blogs; a 2022 FreeTAKServer CVE
> cluster covers web-layer post-compromise primitives; and the adjacent
> track-spoofing detection literature (ADS-B/AIS/GNSS) is rich and directly
> transferable. The consolidation layer — a structured taxonomy mapping CoT
> misuse to detections — is what was missing. That is TAK-ATK's contribution.

This page is the repo's bibliography and honest accounting of what it does and
doesn't add. Individual technique pages cite the specific sources they rely on.

## 1. CoT / TAK protocol & trust model (primary sources)

| Source | What it establishes | Gap it leaves |
|---|---|---|
| [CoT Base-Event Schema XSD (MITRE/DoD, in ATAK-CIV repo)](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd) | Authoritative CoT 2.0 schema; `detail` is free-form "lax"; `uid` is a client-chosen name; last-event-by-timestamp overwrites same `uid`. | Defines the trust gap but offers **no** detection, no identity binding, no anomaly logic. |
| [Stevenson et al., *Cursor on Target: Research for a Sensor Network* (PMC3615829)](https://pmc.ncbi.nlm.nih.gov/articles/PMC3615829/) | Peer-reviewed: CoT uses a **validation-based, not cryptographic** trust model — no message-layer authentication or integrity. | Establishes root cause; predates the TAK misuse surface; no post-compromise threat model. |
| [MITRE CoT Message Router User's Guide (MP090284)](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf) | CoT event semantics, the `how` provenance enumeration, routing. | Reference spec only; no security analysis. |
| [takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/) | TAK Protocol v0/v1 wire framing (`0xbf` magic, mesh `239.2.3.1:6969`, stream varint), Protobuf `TakMessage`, version negotiation. | Documents byte signatures; ships no IDS rules; no Protobuf-aware monitoring guidance. |
| [De-mystifying the TAK protocol (Ballantyne Cyber)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/) | Independent reverse-engineering of TAK framing and the parse path to `cotEvent.detail.contact.callsign`. | Hands defenders byte signatures but stops short of packaged detections. |
| [OpenTAKServer docs (security / Marti / mission / models)](https://docs.opentakserver.io/security.html) | Civilian OSS server: **unauthenticated Marti on 8080**, cleartext-streaming risk, cert-CN→username mapping, clean relational CoT schema. | Describes seams operationally; no anomaly rules, no cert-to-claim binding monitor. |
| [TAK Server (TAK-Product-Center) + Config Guide v5.2](https://github.com/TAK-Product-Center/Server) | Official telemetry & trust model: native logs, the opt-in `marti_data_access_audit_log`, x509 group/cert auth, federation, cert signing on 8446. | Availability/debug-oriented logging; no security-event schema; audit logger can be silently disabled. |

## 2. Vulnerability disclosures (post-compromise primitives)

The public CVE record for the TAK ecosystem is dominated by one cluster in an EOL
FreeTAKServer / FreeTAKServer-UI release (1.9.8). They are valuable as **labbable
web-layer primitives with concrete log signatures**, not as the whole story.

| CVE / issue | Class | Maps to |
|---|---|---|
| [CVE-2022-25506](https://nvd.nist.gov/vuln/detail/CVE-2022-25506) | SQLi in `/AuthenticateUser` (FTS-UI 1.9.8) | [`TAK-PRV-001`](../techniques/TAK-PRV-001-authenticateuser-sqli/) |
| [CVE-2022-25507](https://nvd.nist.gov/vuln/detail/CVE-2022-25507) | Stored XSS via `Callsign` | [`TAK-PRV-002`](../techniques/TAK-PRV-002-callsign-stored-xss/) |
| [CVE-2022-25508](https://nvd.nist.gov/vuln/detail/CVE-2022-25508) | Unauth route flood / DoS `/ManageRoute/postRoute` | [`TAK-IMP-008`](../techniques/TAK-IMP-008-bus-route-flooding-dos/) |
| [CVE-2022-25510](https://nvd.nist.gov/vuln/detail/CVE-2022-25510) | Hardcoded Flask `SECRET_KEY` → forged admin cookie | [`TAK-PER-004`](../techniques/TAK-PER-004-forged-cookie-admin-takeover/) |
| [CVE-2022-25511](https://nvd.nist.gov/vuln/detail/CVE-2022-25511) / [FTS #293](https://github.com/FreeTAKTeam/FreeTakServer/issues/293) | Path-traversal arbitrary file write → RCE via `/Marti/sync/missionupload` | [`TAK-PER-003`](../techniques/TAK-PER-003-missionupload-path-traversal/) |
| [CVE-2022-25512](https://nvd.nist.gov/vuln/detail/CVE-2022-25512) | API/WebSocket key leak (FTS-UI) | [`TAK-PER-004`](../techniques/TAK-PER-004-forged-cookie-admin-takeover/) |

**Note the imbalance:** the official TAK Server / Marti, `taky`, OpenTAKServer,
and FTS 2.x post-compromise surface is **under-published** relative to this one
1.9.8 cluster. Treat the cluster as illustrative, not representative.

Real-world precondition evidence: a published third-party OSINT disclosure
([Cyber Intel Service](https://cyberintelservice.com/exposed-tak-server-israel-poi-osint/))
documents internet-reachable, unauthenticated instances serving downloadable data
packages. We cite it **only** to establish that the assume-breach precondition
occurs in the wild — never as a target. Do not probe any system you are not
authorized to assess ([`ETHICS-AND-AUTHORIZATION.md`](ETHICS-AND-AUTHORIZATION.md)).

## 3. Demonstrated CoT misuse tooling (civilian)

| Tool | Demonstrates |
|---|---|
| [niccellular/forcedelete](https://github.com/niccellular/forcedelete) | Remotely deletes another user's map item via `t-x-d-d` referencing the victim `uid`, honored with no ownership check → [`TAK-IMP-005`](../techniques/TAK-IMP-005-forced-marker-removal/). |
| [snstac/pytak](https://github.com/snstac/pytak) + [takproto](https://takproto.readthedocs.io/) | Off-the-shelf forging/parsing of arbitrary CoT (ghost units, spoofed callsigns, replays, emergency beacons) over mesh or mTLS stream. |
| [dfpc-coe/node-CoT](https://github.com/dfpc-coe/node-CoT) | Explicit emergency/geofence/chat/geometry type catalog; CoT↔Protobuf↔GeoJSON. |
| [NERVsystems/cotlib](https://github.com/NERVsystems/cotlib) | Security-focused Go validation library — effectively a checklist of per-event validations a hardened broker should perform. |

These prove the techniques are reproducible with **public, civilian** tooling and
need no DoD credentials — which is precisely why defenders need the detections.

## 4. Transferable detection literature (adjacent domains)

CoT is, structurally, an **unauthenticated self-reported track protocol** — the
same shape as ADS-B (aircraft), AIS (ships), and raw GNSS. That field's detection
methods port directly, with one caveat.

| Source | Transferable method |
|---|---|
| [Strohmeier et al., *Security of ADS-B* (arXiv 1307.3664)](https://arxiv.org/abs/1307.3664) | Kinematic/Kalman plausibility, group/track verification, ghost-aircraft flooding analysis. |
| [ADS-B/AIS/GNSS spoof-detection ML survey (arXiv 1904.09969)](https://arxiv.org/pdf/1904.09969) | LSTM track autoencoders, trajectory-segmented Isolation Forest, residual/chi-square tests, the "**injected tracks are too clean** (no GNSS jitter)" finding. |
| Multi-sensor fusion under False Data Injection (Automatica 2022 and related) | Residual-based FDI detectors, KL-divergence source isolation, **stealthy slow-drift** attacks that evade chi-square tests. |

> **The caveat (`transfer-notes`).** ADS-B/AIS have an RF **physical layer**
> (multilateration / TDOA / RSS) enabling *secure location verification* that CoT
> has no analogue for — CoT rides TLS over IP, with no independent measurement of
> where the sender physically is. So roughly the **content/kinematic half** of the
> ADS-B taxonomy transfers; the **PHY-verification half does not.** CoT's
> replacement for PHY verification is **cert-identity binding + cross-source
> ground truth** ([`DETECTION-THEMES.md`](DETECTION-THEMES.md) T1, T2).

## 5. What was unpublished — and what this repo now provides

From the literature sweep, the items below were **unoccupied**. This repo now
ships *reference starting points* for several (marked ✅); the rest remain open.
"Reference" means a runnable demonstration, **not** a validated production
detector — the open work is validation on real PLI with measured false-positive
rates.

1. A structured **ATT&CK-style taxonomy** of post-compromise civilian-TAK CoT
   misuse mapped to detections — ✅ provided ([`TAXONOMY.md`](TAXONOMY.md), `techniques/`).
2. A **cert-CN ↔ asserted-uid/callsign/group binding detector** — ✅ reference in
   [`../tools/detect_demo.py`](../tools/detect_demo.py) (theme T1). **Still open:**
   measured false-positive rates and a normal cert→uid cardinality baseline on real traffic.
3. **CoT-specific kinematic-plausibility** detection — ✅ reference (theme T2 in
   `detect_demo.py`). **Still open:** validation on real TAK PLI.
4. A **GNSS-jitter / injection-cleanliness** signature for CoT (the AIS
   "too-clean" finding is unported) — **still open** (theme T3).
5. A public **labeled benign-vs-spoofed CoT corpus** — ✅ a synthetic one is
   provided ([`../datasets/`](../datasets/) via [`../tools/gen_corpus.py`](../tools/gen_corpus.py)).
   **Still open:** a realistic captured corpus with real-net messiness (jitter,
   reconnects, sensor bridges) and a PCAP set.
6. A **federation-provenance / cross-federate attribution** scheme.
7. Detection guidance for **non-positional CoT abuse** — GeoChat impersonation,
   data-package poisoning, video/map-tile reference tampering.
8. A published **`marti_data_access_audit_log` field schema** + sample lines.
9. **Protobuf-aware (TAK Protocol v1) IDS** guidance beyond magic-byte matching.
10. A threat model for the **unsigned data-package supply chain**, mesh
    `TakControl` version-downgrade, and plugin signing/load-time logging.

If you close one of these, please contribute it back (see
[`../CONTRIBUTING.md`](../CONTRIBUTING.md)).
