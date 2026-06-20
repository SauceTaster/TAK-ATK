---
id: TAK-XXX-000              # e.g. TAK-DEC-001  (see docs/TAXONOMY.md for prefixes)
title: Short imperative name of the technique
tactic: Deception / Impact   # tactic family from docs/TAXONOMY.md (compound labels OK). One of: Reconnaissance / Discovery | Collection / Exfiltration | Deception / Impact | Deception / Collection | Defense Evasion | Persistence | Lateral Movement / Command & Control | Privilege Escalation / Credential Access | Stale-time & Replay
status: theoretical         # theoretical | poc (runs in lab) | observed (seen in lab/wild)
coverage: both              # attack-only | detection-only | both
position: P1                # minimum vantage point from docs/THREAT-MODEL.md (P0..P4)
components:                 # which TAK pieces are involved
  - CoT stream
  - GeoChat
civ_tooling: true           # reproducible with civilian OSS only?
tooling:                    # which tools, if any
  - pytak
detectability: medium       # low | medium | high  (how hard for a defender to see, with the ideas below)
references:
  - "[Short label](https://example.com)"
---

<!-- Copy this file to techniques/<ID>-<slug>/README.md and fill it in. The YAML
frontmatter MUST be the FIRST bytes of the file (GitHub only renders it then).
A technique may legitimately be ATTACK-ONLY, DETECTION-ONLY, or BOTH — set
`coverage` honestly; an ATTACK-ONLY entry still requires Observable artifacts. -->

# {id} — {title}

## Summary
<!-- 2–4 sentences: what the adversary does, and why it matters to the COP / the
human looking at the map. Lead with the *effect*, not the mechanism. -->

## Preconditions / Required access
<!-- Concretely, what must the adversary already have? Reference the threat-model
position (P0–P4). E.g. "A valid client certificate enrolled to the target server
(P1). No special role required." -->

## Attack
<!-- One of:
  - For coverage: both | attack-only  -> describe the mechanism. Keep it at the
    research level: the CoT/field/endpoint involved and what makes it work
    (which trust assumption from the threat model it abuses). If a lab PoC
    exists, link it: see ./poc/ (lab-only — see /lab).
  - For coverage: detection-only -> write "Attack: theoretical — described at a
    conceptual level; no PoC. Left as an exercise / for a human to assess."
Never include targeting of real infrastructure, real identities, or a
point-and-shoot weapon. Illustrative CoT snippets should use obviously-fake,
lab values. -->

### Illustrative artifact (lab-only, fields fabricated)
```xml
<!-- A short, defanged example of what the malicious message/request looks like.
     Use placeholder coordinates and UIDs. This exists to ground DETECTION, not
     to be copy-pasted at a target. -->
```

## Observable artifacts
<!-- THE BRIDGE TO DETECTION. Where does this show up?
  - On the wire (CoT stream): which event type, which detail fields, rate, etc.
  - Server telemetry: which log line / API call / audit event / federation event.
  - State / cross-source: what looks wrong when compared to ground truth.
List the concrete, observable signals even if the Detection section below is a
TODO — this is what lets a human build the detection later. -->

## Detection (conceptual)
<!-- Detection-format for this repo is CONCEPTUAL / PSEUDOCODE (not shipped rule
packs). Describe the logic plainly, then pseudocode if helpful. For an
attack-only entry, write "Detection: TODO — left as an exercise for the reader;
candidate signals are listed under Observable artifacts." -->

```text
# pseudocode
for each CoT event E on the stream:
    if implausible(E) relative to prior state / physics / roster:
        raise alert(E.uid, reason)
```

**Confounders / false positives:** <!-- legitimate behavior that looks similar
(GPS jitter, genuine fast movers, role changes, reconnects). A detection idea is
only useful if it survives these. -->

## Mitigations / hardening
<!-- Config, architecture, or process changes that reduce the technique's value
or impact (ACLs, certificate-to-identity binding, federation filters, input
validation, monitoring). -->

## Notes & open questions
<!-- Anything unresolved, ideas for follow-on research, links to related
techniques via their IDs (e.g. relates to TAK-IMP-002). -->
