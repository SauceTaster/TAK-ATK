---
id: TAK-PER-002
title: Malicious Datapackage Push
tactic: Persistence
status: theoretical
coverage: both
position: P2
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, Marti, Mission, data-packages]
civ_tooling: true
tooling: [curl, ATAK, zip, pytak]
detectability: medium
references:
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[FreeTAKServer issue #293 (path traversal -> RCE)](https://github.com/FreeTAKTeam/FreeTakServer/issues/293)"
---

# TAK-PER-002 — Malicious Datapackage Push

## Summary
A mission owner can poison the Common Operating Picture for *every subscriber at once* by uploading a single data package whose `manifest.xml` carries `onReceiveImport="true"` (auto-import on receipt) or `onReceiveDelete="true"` (silent removal). When that package lands in a mission, the server fans it out and each subscribed client unpacks and applies it without a tap: malicious map-source overlays, named POIs, drawing/zone shapes, preference (`.pref`) changes, trust/cert material, or even an APK appear on operators' screens — or approved content silently vanishes. Because the package persists in the mission store and re-applies to every client that joins or re-syncs later, the effect is durable and self-propagating: this is a *persistence* primitive, not a one-shot injection. The operator sees a COP that looks normal but is quietly steered by attacker-supplied content.

## Preconditions / Required access
- **Threat-model position P2** (privileged client / mission owner). The adversary holds a valid enrolled client cert (P1) *and* has write/owner rights to at least one mission or the Marti data-package upload endpoint — e.g. a compromised mission owner, an over-permissive default mission ACL, or a stolen package-upload token.
- No server foothold (P3) is required: the abuse rides the *intended* package-distribution mechanism. A P3 attacker can do this too, but the point of this technique is that ordinary mission-owner privilege is sufficient.
- Client-side auto-apply must be reachable: targets are ATAK-CIV / iTAK / WinTAK-CIV clients that honor manifest import flags. Server File Blocker policy (below) determines which content types survive transit.

## Attack
The mechanism abuses the **trust assumption that a data package delivered through the mission plane is benign and may be applied automatically**. TAK's mission-package format is a ZIP containing a `MissionPackageManifest`; the manifest's `Configuration` parameters `onReceiveImport` and `onReceiveDelete` are *client-side directives* that tell the receiving app to import (or delete) the bundled `Content` entries with no operator confirmation. The flags are sender-asserted and travel with the package; nothing in the trust model binds "this package may auto-apply" to a verified author identity, content allowlist, or review step. Marti distributes the package to all mission subscribers, so one privileged upload reaches the whole COP.

What the bundled content can do once auto-imported:
- **Overlays / map-source** — a `.xml` map-source `Content` can repoint clients at an attacker-controlled tile/WMS host, or add deceptive overlays, drawing shapes (`u-d-*`), and zones (`r-*`) that re-render on every sync.
- **Named POIs / markers** — CoT atoms baked into the package paint persistent ghost units or relabel/overwrite existing markers by `uid` (last-write-wins), reinforcing [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/) / [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) but in a form that *re-applies on join*.
- **Preferences (`.pref`)** — config changes (server URL/port, connector toggles, callsign/`__group`) that silently re-home or downgrade a client; this is the highest-value content type and is **blocked by default** by the server File Blocker for exactly this reason.
- **Certs / trust material** — a bundled `.p12`/CA entry attempts to alter the client trust store, enabling later impersonation or rogue-server redirection.
- **APK** — an Android package staged for sideload, a path toward client-side code execution / persistence.
- **`onReceiveDelete="true"`** — instead of adding, the manifest names content to *remove*, silently deleting approved overlays, geofences, or POIs from every subscriber — a denial-of-picture that looks like nothing happened.

The persistence property is the durable mission store plus re-sync: a client that was offline, or that joins the mission tomorrow, pulls and applies the poisoned package on connect. A `uid` collision (re-using an existing package or mission-content UID) lets the malicious package *masquerade as an update to trusted content*, so subscribers accept it as a legitimate refresh.

### Illustrative artifact (lab-only, fabricated)
Fabricated mission-package upload over the Marti sync plane, followed by the poisoned manifest. All values are obviously fake.

```http
PUT /Marti/sync/missionupload?hash=deadbeef&filename=LAB-ALPHA-update.zip HTTP/1.1
Host: lab-tak.invalid:8443
Content-Type: application/zip
# zip body contains manifest.xml + bundled content below
# then attach to mission so it fans out to all subscribers:
PUT /Marti/api/missions/LAB-ALPHA-MISSION/contents HTTP/1.1
Host: lab-tak.invalid:8443
{ "hashes": ["deadbeef"] }
```

```xml
<MissionPackageManifest version="2">
  <Configuration>
    <Parameter name="uid" value="GHOST-1138"/>
    <Parameter name="name" value="LAB-ALPHA-update"/>
    <Parameter name="onReceiveImport" value="true"/>
    <Parameter name="onReceiveDelete" value="true"/>
  </Configuration>
  <Contents>
    <Content ignore="false" zipEntry="maps/rogue-source.xml"/>   <!-- repoints tiles to lab host 0.0/0.0 -->
    <Content ignore="false" zipEntry="prefs/config.pref"/>       <!-- server/connector override (File-Blocker target) -->
    <Content ignore="false" zipEntry="overlays/poi.cot"/>        <!-- persistent ghost POI at 12.3456 / -98.7654 -->
    <Content ignore="false" zipEntry="payload/LAB-ALPHA.apk"/>   <!-- staged sideload -->
  </Contents>
</MissionPackageManifest>
```

## Observable artifacts
This technique is loud in the package/mission telemetry even though it is quiet on the CoT stream — fill all layers:

- **On the wire / server telemetry:** a `PUT /Marti/sync/missionupload` followed by a mission-content attach in `takserver-api.log` / `marti_data_access_audit_log`, principal = the mission-owner cert CN. The **Data Package / Mission File Blocker** log entries are the flagship signal: `.pref`/config entries are *blocked by default*, so a block event names a package that *tried* to auto-apply preferences. Manifest `uid` **collisions** (an upload re-using an existing package or mission-content UID) appear as overwrite/replace events. Burst of mission-content fan-out messages to all subscribers shortly after a single upload.
- **In the package itself (auto-archived):** the server retains uploaded packages; a scan of the ZIP shows `onReceiveImport="true"` / `onReceiveDelete="true"` in the manifest, `Content` entries with high-risk extensions (`.pref`, `.apk`, `.p12`, map-source `.xml`), and map-source URLs pointing at **non-allowlisted hosts**.
- **Client / cross-source:** subscriber clients suddenly share a new overlay, tile source, or preference change with no corresponding human action; or approved content disappears across many clients simultaneously (the `onReceiveDelete` tell). A package hash that does **not** match the approved-baseline manifest set. Source cert CN whose historical role never previously pushed packages (theme: **cert↔callsign/UID/group binding**).

## Detection (conceptual)
Detection layers **File-Blocker policy enforcement**, **manifest inspection of auto-archived packages**, and **baseline hash/diff** of mission content. The core logic: any package that asserts an auto-apply/auto-delete flag, bundles a high-risk content type, references an off-allowlist host, or collides on a UID with existing trusted content is suspicious and must be reviewed before (or quarantined after) fan-out. Reference themes: **mission/config/package change detection** (FIM + manifest `onReceiveImport`/`onReceiveDelete`=true), **rate/volume anomalies** (one upload → many-subscriber fan-out), and **cert↔group binding** (which CN is allowed to push packages).

```
on each uploaded/auto-archived package P (from Marti sync + File-Blocker log):
    m = parse_manifest(P)
    if m.onReceiveImport == true or m.onReceiveDelete == true:
        score += 3                      # auto-apply directive present
    for c in m.contents:
        if ext(c) in {.pref, .apk, .p12, .jks}:        score += 3   # File-Blocker high-risk
        if is_map_source(c):
            for url in extract_urls(c):
                if host(url) not in TILE_ALLOWLIST:     score += 2   # off-allowlist redirect
    if m.uid in existing_mission_content_uids and hash(P) != approved_baseline[m.uid]:
        score += 3                      # UID collision masquerading as trusted update
    if uploader_cn not in cns_allowed_to_push_packages:
        score += 2                      # cert/group binding violation
    if hash(P) not in approved_baseline_hashes:
        score += 1                      # not a known-good package

    if score >= THRESHOLD:
        quarantine_before_fanout(P)
        alert("malicious datapackage push", uploader_cn, m.uid, mission)

# also: assert File Blocker still blocks .pref by default
on coreconfig_change or fileblocker_policy_change:
    if pref_blocking_disabled or fileblocker_relaxed:
        alert("File Blocker weakened — datapackage push surface widened")
```

**Confounders / false positives:** legitimate mission owners routinely push benign overlays, route updates, and map-source packages — `onReceiveImport="true"` is *normal* for many intended workflows, so the flag alone is not malice; combine it with content-type/host/UID signals. Vendor or community map-source packages may legitimately reference external tile hosts (allowlist must include them). Versioned content updates legitimately re-use a `name`/UID, so UID reuse is only suspicious when the hash diverges from an approved baseline. Tune `TILE_ALLOWLIST` and `cns_allowed_to_push_packages` per deployment before enabling.

## Mitigations / hardening
- **Keep the Data Package / Mission File Blocker enabled and strict.** `.pref`/config is blocked by default — keep it that way and extend the blocklist to `.apk`, `.p12`, `.jks`, and any executable/config content you do not intend to distribute. FIM the File-Blocker policy in `CoreConfig.xml` and alert on relaxation.
- **Treat `onReceiveImport`/`onReceiveDelete` as privileged.** Where the deployment allows, prefer operator-confirmed import over silent auto-apply; require review/approval before a package with auto-apply flags fans out to a mission.
- **Scope mission write/owner rights tightly** and bind package-push capability to specific cert CNs / groups; review default mission ACLs so ordinary members cannot attach auto-applying content.
- **Maintain an approved-package baseline** (hash + manifest) and quarantine-then-review any upload that diverges, collides on a UID, or references an off-allowlist tile/WMS host.
- **Allowlist map-source / tile hosts**; reject map-source content pointing at unknown destinations.
- **Patch the server.** On FreeTAKServer the upload/sync surface compounds with path-traversal-to-RCE (issue #293); an exposed, unpatched instance turns package push into full compromise.

## Notes & open questions
- Persistence sibling to [TAK-PER-001](../TAK-PER-001-rogue-cert-issuance/) (rogue cert issuance): both establish durable footholds, one via trust material and one via auto-applying content. The bundled-cert variant here directly feeds [TAK-PER-001](../TAK-PER-001-rogue-cert-issuance/).
- The auto-applied POI/overlay payloads are the durable, re-syncing form of [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (uid-hijack overwrite) and [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/) (ghost-unit injection); the `onReceiveDelete` variant is a packaged, persistent cousin of [TAK-IMP-005](../TAK-IMP-005-forced-marker-removal/) (forced marker removal). A `.pref` connector-override payload overlaps [TAK-EVA-003](../TAK-EVA-003-connector-hardening-downgrade/) (connector-hardening downgrade). Discovery precursor: [TAK-DIS-002](../TAK-DIS-002-exposed-server-datapackage-discovery/) (exposed-server datapackage discovery) can hand an outsider the mission-owner material that promotes them to P2.
- Open question: there is no public, validated corpus of "benign vs. malicious" auto-apply manifests, so the import-flag heuristic leans heavily on content-type and host signals; building a labeled baseline of legitimate mission-package patterns per deployment is the practical gap.
- Open question: client-side enforcement of import flags varies by app/version (ATAK-CIV vs iTAK vs WinTAK-CIV); a defender cannot assume a blocked content type on the server is also refused on every client, so server-side quarantine is the reliable control point.
