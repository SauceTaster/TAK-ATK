---
id: TAK-COL-002
title: Mission Bulk Exfiltration
tactic: Collection / Exfiltration
status: observed
coverage: both
position: P2
components: [TAK Server, Marti, Enterprise Sync, Data Package, OpenTAKServer]
civ_tooling: true
tooling: [curl, pytak, ATAK-CIV, WinTAK-CIV, takserver-api.log, marti_data_access_audit_log]
detectability: medium
references:
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
---
# TAK-COL-002 — Mission Bulk Exfiltration

## Summary
An actor with mission-owner or admin-tier credentials drains the entire contents of one or more missions — every historical CoT event, every uploaded attachment (imagery, KMZ, PDFs, GeoTIFFs), and every enterprise-sync data package — through the Marti mission and sync REST endpoints. The effect on the Common Operating Picture is not visible distortion but silent loss of confidentiality: the COP's accumulated tactical history, named-area-of-interest overlays, and shared situational products are copied wholesale to an attacker-controlled host. Because the reads ride normal authenticated channels, the operator sees nothing change on screen, and unless the data-access audit log is enabled the pulls leave only thin web-server traces.

## Preconditions / Required access
- Valid enrolled client certificate (P1) **plus** mission-owner or administrator scope (P2). Mission-scoped tokens grant subscribe/read on a named mission; an admin cert is unrestricted across **all** missions and enterprise-sync content regardless of who created them.
- Network reach to Marti REST: HTTP 8080 (frequently unauthenticated on misconfigured FreeTAKServer/dev deployments), HTTPS 8443, or the OpenTAKServer API. Mission read APIs are the abuse surface; no write or delete capability is needed.
- The trust assumption abused: TAK treats the **client certificate as a coarse connection-level credential**, not a per-resource authorization. Mission membership and admin role are checked at coarse granularity; there is no native rate, sequence, or volume control on legitimate reads, and no binding between "this CN normally touches missions {A,B}" and "this CN just enumerated all 47 missions."

## Attack
Marti exposes mission contents over predictable, enumerable REST paths. The collection workflow is:
1. **Enumerate** missions via `GET /Marti/api/missions` to recover every mission name, even ones the actor never participated in (admin scope) or was passively added to.
2. **Pull CoT history** per mission via `GET /Marti/api/missions/<name>/cot` — this returns the full historical CoT event set (positions, tracks, markers, drawings, remarks), not just the live SA snapshot.
3. **List and fetch attachments / sync resources** via the mission's content listing and the enterprise-sync content endpoints (`GET /Marti/sync/content?hash=<sha256>`, `GET /Marti/sync/search`, mission `contents` links). This recovers data packages, imagery, and any file uploaded into the mission.
4. **Iterate** across the enumerated set, often sequentially and at machine speed, mirroring the server's mission store locally.

No CoT injection occurs; this is pure read-side collection. Because mission CoT, attachments, and packages are all reachable through stable hashes and names, a single script with one valid cert can mirror an entire deployment. On OpenTAKServer the same data also lands in the relational store (cot/euds/points tables and the file/data-package tables), so a server-foothold variant (P3) can bypass Marti entirely — but the P2 REST path needs no foothold.

### Illustrative artifact (lab-only, fabricated)
```http
GET /Marti/api/missions HTTP/1.1
Host: lab-tak.invalid:8443
# (mutual-TLS; client cert CN=LAB-ADMIN-01)

GET /Marti/api/missions/LAB-RECON-AOI/cot HTTP/1.1
Host: lab-tak.invalid:8443

GET /Marti/sync/content?hash=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef HTTP/1.1
Host: lab-tak.invalid:8443
```
Representative single CoT record returned in a mission history pull (fabricated):
```xml
<event version="2.0" uid="GHOST-1138" type="a-f-G-U-C"
       time="2026-06-20T11:00:00Z" start="2026-06-20T11:00:00Z"
       stale="2026-06-20T11:05:00Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="100.0" ce="9.0" le="9.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <__group name="Cyan" role="Team Member"/>
    <remarks>NAI overlay note</remarks>
  </detail>
</event>
```

## Observable artifacts
- **Server telemetry / web logs:** `takserver-api.log` shows a burst of `GET /Marti/api/missions/*/cot`, `/Marti/sync/content`, and `/Marti/sync/search` from a single client over a short window. The `marti_data_access_audit_log` (when enabled) records per-CN read events against named missions/resources — the highest-fidelity source. **Its absence or sudden silence is itself a signal:** an admin can disable this logger, so a transition from "logging" to "not logging" is an anti-forensics indicator.
- **On the wire:** a high read-to-write ratio for one TLS session — many GETs, near-zero CoT writes back. Large aggregate response bytes on 8443/8080. Sequential, alphabetical, or hash-ordered access patterns inconsistent with interactive human browsing.
- **Cross-source:** the CN performing the pulls touches missions it has no prior subscribe/PLI history with; reads occur outside the operator's normal active hours; the same CN's live CoT PLI stream may be absent during the pull window (script using a cert that isn't simultaneously a live client).
- **Volume:** unique-mission and unique-content-hash counts per CN spike far above baseline; total content bytes egressed per session is an outlier.

## Detection (conceptual)
Primary logic: **enable and ship the `marti_data_access_audit_log`**, then baseline per-CN mission/resource read behavior and alert on bulk, sequential, or off-pattern access — plus alert when the audit logger itself goes dark. This is principally a **rate/volume-anomaly** problem (T4: per-cert event and unique-resource rates, read/write asymmetry) reinforced by **cert↔group binding** (T1: does this CN historically own/participate in the missions it is now reading?) and **mission/config change detection** (T7: audit logger or CoreConfig toggled off).

```text
# Per-CN read-behavior baseline + anti-forensics check
for window W (e.g. 5 min, sliding):
    for each cert CN in audit_log ∪ api_log:
        m_uniq   = count_distinct(mission_name read by CN in W)
        h_uniq   = count_distinct(content_hash read by CN in W)
        bytes    = sum(response_bytes for CN in W)
        writes   = count(CoT writes / mission updates by CN in W)
        rw_ratio = reads(CN) / max(writes, 1)
        novel    = missions read by CN not in historical_membership[CN]

        if m_uniq > P95(baseline.m_uniq[CN]) and sequential_order(reads):
            alert("bulk sequential mission pull", CN, m_uniq)
        if rw_ratio > P99(baseline.rw_ratio) and bytes > P99(baseline.bytes):
            alert("read-heavy exfil pattern", CN, bytes)
        if novel non-empty and role(CN)=="admin":
            alert("admin reading non-owned missions", CN, novel)

# Anti-forensics: the logger is supposed to be on
if audit_log_enabled(t-1) and not audit_log_enabled(t):
    alert("marti_data_access_audit_log disabled", actor=last_config_writer)
if expected_audit_events(W) > 0 and observed_audit_events(W) == 0:
    alert("audit log unexpectedly silent")
```
Correlate the audit-log read stream with the live CoT/PLI stream for the same CN: a cert pulling many missions while emitting no live SA is a script, not a person panning a map. Pair with **network/transport fingerprinting** (T9) — a JA3 matching `pytak`/`curl` rather than a genuine ATAK/WinTAK client on the API port strengthens the case.

**Confounders / false positives:** legitimate enterprise-sync clients and mission "sync all on join" behavior produce naturally bulk, sequential reads; a new operator onboarding to many missions, a mission-archival/backup job, or a federation cold-start can all look like exfiltration. Admin tooling and health-check scrapers hit `/Marti/api/missions` routinely. Baseline per-role (admin vs. member vs. service account), whitelist known backup/service CNs, and treat first-seen-CN spikes as lower-confidence until a baseline exists.

## Mitigations / hardening
- **Turn the audit log on and protect it.** Enable `marti_data_access_audit_log`, ship it off-box to the SIEM in near-real-time, and FIM/alert on any change to its enabled state in `CoreConfig.xml`. Treat logger-disable as a P1 security event.
- **Least-privilege missions.** Scope certs to the missions an operator actually needs; avoid issuing broad admin certs for routine work. Require per-mission ACLs/passwords for sensitive missions rather than relying on a single admin tier.
- **Rate-limit and cap** mission/sync read endpoints per CN at the reverse proxy; reject anonymous HTTP 8080 access to Marti in production (HTTPS + mutual-TLS only).
- **Rotate and constrain certs;** short lifetimes and CN==callsign conventions make per-CN baselining meaningful. Revoke promptly on role change or suspected compromise.
- **Egress monitoring** on the server host catches the second hop (server → attacker storage) when the actor stages data before exfil.

## Notes & open questions
- Relates to [TAK-COL-001](../TAK-COL-001-passive-cop-subscription/) (Passive COP Subscription — single-mission / live SA scraping) as the bulk, cross-mission escalation of the same collection capability.
- Relates to config-tamper techniques (e.g. [TAK-EVA-003](../TAK-EVA-003-connector-hardening-downgrade/) — Connector Hardening Downgrade) where the same P3 actor disables the audit logger or alters `CoreConfig.xml` to blind detection before collecting.
- Open problem: distinguishing legitimate enterprise-sync "join → pull everything" from malicious mirroring is unsolved without per-role behavioral baselines; the injection-cleanliness theme does not apply (reads carry no GNSS jitter signal), so detection rests almost entirely on volume/rate + binding heuristics.
- Open problem: server-foothold (P3) collection directly from the relational store (OpenTAKServer cot/euds/points and data-package tables) bypasses Marti audit logging entirely — database-layer access logging is the only sensor there and is rarely enabled in civilian deployments.
