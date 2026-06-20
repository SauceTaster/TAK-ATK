# Ethics, Authorization & Scope

> **Read this before using anything in this repository.**

TAK-ATK is **defensive security research**. Its purpose is to enumerate how a
Team Awareness Kit (TAK) deployment can be *misused by an actor who already has
legitimate access*, so that defenders can **detect and mitigate** that misuse.
The threat catalog exists to drive detection engineering — the same way
[MITRE ATT&CK](https://attack.mitre.org/) and
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) document
offensive technique so that blue teams can build coverage for it.

## The deal

You may use this material **only** when **all** of the following are true:

1. **You own the system, or have explicit written authorization** to test it
   (a signed rules-of-engagement / penetration-test agreement, a CTF you are
   registered for, or your own lab).
2. **You are operating against infrastructure you are permitted to touch** — a
   local lab, a test enclave, or a scoped engagement. **Never** against a
   production network you are not authorized to assess, and **never** against
   live operational situational-awareness systems used by emergency responders
   or the military.
3. **Your intent is to improve defense** — detection, hardening, training, or
   research that will be responsibly disclosed.

If you cannot satisfy all three, **stop**.

## Hard scope limits for this repository

These keep the project on the right side of the line. Contributions that violate
them will be rejected.

- **Civilian tooling and data only.** Everything here is built and reproduced
  with the **civilian** TAK ecosystem — ATAK-CIV / iTAK / WinTAK-CIV, the
  publicly released TAK Server, and open-source libraries (`pytak`, `takproto`,
  FreeTAKServer, `taky`, etc.). **No** export-controlled or CAC-gated mil-SDK
  material, **no** classified data, **no** real unit dispositions, callsigns,
  certificates, server addresses, or feeds from any operational deployment.
  The DoD TAK enterprise and other operational servers are discussed only as
  *abstract targets to reason about* — never as live systems to be touched.
- **Lab-only proof-of-concept.** Any runnable code targets a **local lab TAK
  Server you stand up yourself** (see [`/lab`](../lab/)). PoCs are written to be
  pointed at `localhost`/your test enclave and are deliberately *not* packaged
  as point-and-shoot tooling against arbitrary infrastructure.
- **No mass-targeting, no DoS, no malware, no detection-evasion-for-harm.**
  This project does not host worming/auto-spreading code, traffic floods,
  destructive payloads, or techniques whose only purpose is to defeat defenders.
  Where a technique is inherently noisy or destructive, we document its
  **observable signature**, not a polished weapon.
- **Detection-forward.** Every technique entry exists to produce a detection or
  hardening idea. An entry may legitimately ship *attack concept only* (with
  detection left as an explicit exercise for the reader) or *defense only* — but
  the **reason it is here** is always defensive value.

## Why publish this at all?

Because the people who would misuse a compromised TAK deployment do not need
this repository to figure these techniques out — the CoT protocol, the TAK
Server, and the relevant tooling are all public, and most of the core ideas
(spoofed tracks, identity confusion, mission-package poisoning) are already
discussed in conference talks and academic literature (see
[`docs/PRIOR-ART.md`](PRIOR-ART.md)). What defenders *lack* is a consolidated,
detection-oriented map of the misuse surface. Asymmetrically, this material
helps the defender far more than the attacker.

## Responsible disclosure

If, in the course of this research, you discover a **specific vulnerability** in
TAK Server, an ATAK/iTAK/WinTAK client, or an ecosystem project (as opposed to a
*protocol-design property* that this repo documents), report it to the
maintainer / vendor first:

- TAK Product Center: <https://tak.gov/>
- The relevant project's `SECURITY.md` / security advisory process.

Do not open a public issue here with a working exploit for an unpatched,
vendor-specific bug. Protocol-level trust assumptions (e.g., "CoT carries no
per-message authentication of the asserted identity") are *design facts*, not
0-days, and are in scope to document openly.

## Legal

Unauthorized access to or interference with computer systems is a crime in most
jurisdictions (e.g., the U.S. Computer Fraud and Abuse Act, the UK Computer
Misuse Act, and equivalents worldwide). Interfering with systems used for
emergency response or public safety can carry severe additional penalties.
**You are solely responsible for how you use this material.** The authors
provide it for research and defense, with no warranty, and accept no liability
for misuse.
