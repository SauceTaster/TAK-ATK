# Glossary

Quick definitions for the terms used across TAK-ATK. Deeper protocol detail is in
[`COT-PRIMER.md`](COT-PRIMER.md); detection terms in [`DETECTION-THEMES.md`](DETECTION-THEMES.md).

## Ecosystem

| Term | Meaning |
|---|---|
| **TAK** | Team Awareness Kit — a situational-awareness / mapping platform used by military and civilian responders. |
| **ATAK-CIV / iTAK / WinTAK** | The Android / iOS / Windows TAK **clients**. "-CIV" is the civilian release used throughout this repo. |
| **TAK Server** | The official server (a.k.a. **Marti**) that relays CoT between clients, hosts missions, and federates. |
| **EUD** | End-User Device — a TAK client (phone/tablet/laptop) connected to the server. |
| **OpenTAKServer / FreeTAKServer / taky** | Civilian open-source TAK servers used in the lab. |
| **pytak / takproto / node-CoT** | Open-source libraries that build/parse CoT. |

## Protocol

| Term | Meaning |
|---|---|
| **CoT** | Cursor on Target — the XML (or TAK-Protocol-v1 Protobuf) event format describing what/where/when. |
| **COP** | Common Operating Picture — the shared map everyone sees; the asset this repo protects. |
| **PLI** | Position Location Information — an EUD's own self-report (its blue-force dot). |
| **uid** | A CoT event's identifier, **chosen by the sender**. Last-write-wins by `uid`. |
| **type** | MIL-STD-2525-style code, e.g. `a-f-G` (atom, friendly, ground). |
| **affiliation** | The 3rd `type` char: `f` friend, `h` hostile, `n` neutral, `u` unknown, `p` pending, `s` suspect. |
| **dimension** | The 5th `type` char: `G` ground, `A` air, `S` sea-surface, `U` subsurface, `P` space. |
| **stale** | The time a CoT event expires. `stale ≤ time` removes a marker; far-future `stale` pins a ghost. |
| **detail** | Free-form (`lax`-validated) child elements of a CoT event (`contact`, `__group`, `__chat`, `track`, …). |
| **GeoChat** | TAK's chat, carried as CoT type `b-t-f` with a `__chat` detail. |
| **data / mission package** | A ZIP (`MANIFEST.xml`) of overlays/files; `onReceiveImport`/`onReceiveDelete` flags auto-apply it. |
| **Mission / Data Sync** | Shared, subscribable collections of CoT + files (Marti API). |
| **federation** | Server-to-server SA sharing across orgs; trusted at CA/peer granularity, not per-EUD. |
| **CoreConfig.xml** | TAK Server's configuration file (connectors, auth, groups, federation). |
| **TAK Protocol v1 / `0xbf`** | The Protobuf wire format; framed with magic byte `0xbf` (mesh `0xbf 01 bf`, stream `0xbf <varint>`). |

## Security / detection

| Term | Meaning |
|---|---|
| **mTLS** | Mutual TLS — both client and server present X.509 certs. Authenticates the **connection**, not per-message content. |
| **the trust gap** | mTLS authenticates the pipe; CoT identity/position fields are sender-asserted and unbound to the cert. The repo's core thesis. |
| **assume-breach** | The threat model here: the adversary already holds access; we ask what they can do and how to detect it. |
| **P0–P4** | Adversary vantage points (see [`THREAT-MODEL.md`](THREAT-MODEL.md)): P0 on-path/RF, P1 authenticated client, P2 privileged client, P3 server foothold, P4 rogue federate. |
| **T1–T9** | The cross-cutting detection themes (see [`DETECTION-THEMES.md`](DETECTION-THEMES.md)): T1 cert/identity binding, T2 kinematics, T3 injection-cleanliness, T4 rate/volume, T5 type/affiliation/emergency, T6 federation provenance, T7 mission/config/package change, T8 replay/stale, T9 network/transport fingerprint. |
| **JA3 / JA3S** | TLS client/server fingerprints — used to tell a genuine ATAK client from a scripted injector on the encrypted stream. |
| **coverage** | Per technique: `attack-only` (detection left to a human), `detection-only`, or `both`. |
| **Marti API** | TAK Server's REST API (EUD roster, missions, data packages, video, cert signing). |
