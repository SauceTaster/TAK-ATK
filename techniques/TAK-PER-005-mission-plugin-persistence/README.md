---
id: TAK-PER-005
title: Mission Plugin Persistence
tactic: Persistence
status: theoretical
coverage: both
position: P3
components: [TAK Server, Marti API, Mission API, Federation, takserver plugins, CoreConfig.xml]
civ_tooling: true
tooling: [TAK Server (CIV-registerable), takserver plugin SDK, systemd (takserver / takserver-noplugins), OpenTAKServer]
detectability: medium
references:
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[niccellular/forcedelete (t-x-d-d delete plugin)](https://github.com/niccellular/forcedelete)"
---

# TAK-PER-005 — Mission Plugin Persistence

## Summary
An adversary who has reached the TAK Server host plants a persistence foothold that survives restarts and operator cleanup, so the Common Operating Picture is re-poisoned automatically rather than once. Two mechanisms are catalogued: a malicious server-side plugin jar that loads on every `takserver` boot and re-arms its CoT manipulation, and the **Mission Federation Disruption Tolerance** mechanism, which buffers mission changes and replays them to clients/federates after a reconnection — letting a stale or poisoned mission state re-materialize on the COP after defenders believe they have cleared it. The operator sees deleted markers reappear, mission packages re-download, or hostile atoms repopulate minutes after a "clean" restart, with no live injector on the wire.

## Preconditions / Required access
- **Server foothold (P3)**: write access to `/opt/tak` (the takserver install root) — e.g., filesystem access via a separate RCE, a compromised admin shell, or a malicious WebAdmin/CLI session. This is the default position for the plugin-jar variant.
- **Mission owner / privileged client (P2)** suffices for the *disruption-tolerant mission* variant: an account that can create a mission and set its subscription/federation flags, plus the ability to push mission changes. No host shell required for that path.
- **Rogue federate (P4)** is an adjacent enabler: a federate peer marked disruption-tolerant can have its changes replayed into local missions on reconnect (relates to [TAK-CMD-002](../TAK-CMD-002-rogue-federation-peer/) rogue outbound federation peer and [TAK-CMD-003](../TAK-CMD-003-federated-group-mapping-abuse/) federated group-mapping abuse).
- Civilian scope throughout: a freely-registerable TAK Server, OpenTAKServer, or FreeTAKServer instance; no mil-only SDK.

## Attack
The technique abuses two trust assumptions:

1. **Code-on-the-server-is-trusted.** The takserver process auto-loads plugin jars from its plugins directory at startup. A jar dropped there runs in-process with the messaging engine and can register CoT pipeline hooks — re-issuing forced-delete (`t-x-d-d`) events, re-affiliating atoms, or re-injecting markers on a timer. Because it lives in the install tree and re-loads on every boot, a `systemctl restart takserver` (the operator's instinctive remediation) *re-arms* it. TAK ships a `takserver-noplugins` service unit precisely to run without plugins; an attacker may instead ensure the plugin-loading `takserver` unit is the enabled one, or quietly swap which unit is active.

2. **Buffered-mission-changes-are-replayed-verbatim.** Mission Federation Disruption Tolerance is designed so that changes made while a subscriber or federate was offline are queued and replayed on reconnect, so the COP "heals" after a network partition. An attacker who has written poisoned changes into a disruption-tolerant mission (added hostile atoms, deleted friendly markers, swapped a mission package) gets those changes **re-delivered automatically** to every client that reconnects — including operators who just restarted to recover. Last-write-wins on `uid` (latest timestamp overwrites the prior event for that uid) means a replayed poisoned event silently clobbers the operator's corrected one if its `time`/`start` is fresher.

A planted out-of-band server account or self-signed/extra client cert is the credential-layer companion: it lets the adversary re-authenticate and re-push after the original entry vector is closed, and (with mission write scope) keep feeding the disruption-tolerant queue.

### Illustrative artifact (lab-only, fabricated)
Mission flagged disruption-tolerant via the Mission API (fabricated host/token):

```http
PUT /Marti/api/missions/LAB-OVERWATCH?disruptionTolerant=true&federate=true HTTP/1.1
Host: tak.lab.invalid:8443
Authorization: Bearer FAKE-LABTOKEN-0000
Content-Type: application/json

{ "description": "lab mission", "defaultRole": "MISSION_SUBSCRIBER" }
```

Poisoned change buffered into that mission, replayed to reconnecting clients (last-write-wins clobber of a friendly unit on a stable uid):

```xml
<event version="2.0" uid="GHOST-1138" type="a-h-G"
       time="2026-06-20T12:00:05Z" start="2026-06-20T12:00:05Z"
       stale="2026-06-20T12:30:05Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="9999999.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <__group name="Cyan" role="Team Member"/>
    <remarks>replayed on reconnect</remarks>
  </detail>
</event>
```

Persistence companion — plugin jar staged in the install tree (path/name illustrative):

```
/opt/tak/lib/takserver-plugins/ghost-pipeline-0.0.1.jar
```

## Observable artifacts
On the host / server telemetry:
- **New or changed jar** in the plugins directory; plugin count at boot higher than the approved baseline; plugin-load lines in `takserver-messaging.log` naming an unrecognized class/jar.
- **Service-unit drift**: the enabled/active unit flips between `takserver` and `takserver-noplugins`, or a unit file under the systemd tree is modified.
- **FIM hits under `/opt/tak`**: `CoreConfig.xml`, the federation truststore (`fed-truststore.jks`), the certs directory, and the plugins directory change outside a known maintenance window.
- **Out-of-band identity**: a new client cert signed (cert-signing events on 8446) or a new server/WebAdmin account created that does not map to any enrolled operator; `takserver-api.log` shows account/cert creation off-hours.
- **Audit-log tampering**: `marti_data_access_audit_log` silently disabled in `CoreConfig.xml` — itself an anti-forensics signal.

On the wire / in the data:
- **Mission flagged disruption-tolerant / federated** where the operational baseline says it should not be (Mission API state).
- **Reconnect-correlated bursts**: a cluster of mission-change / CoT events delivered to a client within seconds of its TLS session re-establishing on 8089, with `how=m-g` but no live sender session producing them.
- **Resurrection pattern**: an event with a `uid` previously force-deleted (`t-x-d-d`) reappears; a deleted marker or re-affiliated atom returns after a restart with a fresher `time`/`start` than the operator's corrective event.
- **Sender/cert mismatch**: replayed events whose asserted `uid`/`callsign`/`__group` are not bound to any *currently connected* cert session (cert↔callsign/UID/group binding theme) — they originate from the buffer/federate, not a live client.

## Detection (conceptual)
Detection rests on three legs: a host-integrity baseline, a mission-flag inventory, and reconnect-correlation in the CoT stream.

**Leg 1 — host baseline & FIM.** Maintain an approved inventory (hash + path) of plugin jars and the active service unit; alert on any delta. Watch `/opt/tak` with FIM for CoreConfig, certs, truststore, and plugins changes (mission/config/change-detection theme). Treat audit-log disablement as high-severity.

**Leg 2 — mission/identity inventory.** Enumerate missions for the `disruptionTolerant`/`federate` flags and diff against an allowlist; enumerate server accounts and signed certs and diff against the enrolled-operator roster (out-of-band account/cert = alert).

**Leg 3 — reconnect-correlated replay.** Join CoT events to TLS sessions; flag bursts that arrive just after a reconnect but cannot be attributed to a live sender cert, especially events resurrecting a previously-deleted `uid` (replay/stale-time theme + cert-binding theme).

```pseudocode
# Host-integrity
for jar in list(plugins_dir):
    if (jar.path, sha256(jar)) not in approved_plugin_inventory:
        alert("unapproved takserver plugin jar", jar.path, severity=HIGH)
if active_service_unit() != baseline_unit or unit_file_changed("/opt/tak"):
    alert("takserver service-unit drift", severity=HIGH)
for f in fim_events("/opt/tak"):           # CoreConfig.xml, *.jks, certs/, plugins/
    if f.outside_maintenance_window: alert("FIM change under /opt/tak", f.path)
if coreconfig.audit_log_enabled == False:
    alert("marti_data_access_audit_log disabled (anti-forensics)", severity=HIGH)

# Mission / identity inventory
for m in missions_api():
    if (m.disruption_tolerant or m.federate) and m.name not in mission_allowlist:
        alert("unexpected disruption-tolerant/federated mission", m.name)
for acct in server_accounts() + signed_certs():
    if acct.cn not in enrolled_operator_roster:
        alert("out-of-band account/cert", acct.cn, severity=HIGH)

# Reconnect-correlated replay
on cot_event(e):
    sess = tls_session_for(e)             # live cert session, if any
    if sess is None or e.asserted_id not in certs_seen_live[now_window]:
        if e.uid in recently_force_deleted or affiliation_flipped(e.uid):
            if e.time > last_corrective_time[e.uid]:
                alert("replayed/resurrected CoT clobbering corrected state",
                      uid=e.uid, type=e.type, severity=HIGH)
```

**Confounders / false positives:** legitimate plugin upgrades and patch windows change jar hashes and touch `/opt/tak`; disruption tolerance is a *designed, benign* feature for genuinely partitioned networks, so reconnect bursts are normal after real outages; lawful federation legitimately delivers events with no local live sender; vendor maintenance creates accounts/certs. Tune with maintenance-window suppression, a mission allowlist, and an enrolled-operator/CN roster to keep the signal usable.

## Mitigations / hardening
- Run `takserver-noplugins` unless plugins are operationally required; pin the enabled unit and alert on change. Allowlist plugin jars by hash; verify jar signatures; restrict write permissions on `/opt/tak/lib`/plugins to a deploy account only.
- FIM + integrity baseline across CoreConfig.xml, federation truststore, certs, and plugins; ship `takserver-messaging.log`/`takserver-api.log` and cert-signing (8446) events to a SIEM the server admin cannot silently mute.
- Keep `marti_data_access_audit_log` enabled and forward it off-box; alert if it stops.
- Set mission `disruptionTolerant`/`federate` flags deliberately and review them; constrain mission write/owner roles; scope federation group mappings tightly (least privilege on remote→local group).
- Reconcile server accounts and signed client certs against the enrolled-operator roster on a schedule; revoke out-of-band certs and rotate after any suspected host compromise.

## Notes & open questions
- The plugin-jar leg is straightforward host-persistence; the harder, TAK-specific contribution is recognizing **disruption tolerance as a persistence/replay primitive** for the COP — buffered poisoned state that re-delivers itself. Distinguishing a malicious replay from a benign post-partition heal is an open problem; the injection-cleanliness / GNSS-jitter theme is unstudied for replayed CoT and may help (replayed events tend to be byte-identical re-emissions, whereas genuine PLI keeps drifting).
- Relates to: [TAK-CMD-002](../TAK-CMD-002-rogue-federation-peer/) (rogue outbound federation peer) and [TAK-CMD-003](../TAK-CMD-003-federated-group-mapping-abuse/) (federated group-mapping abuse) for rogue-federate replay; [TAK-IMP-005](../TAK-IMP-005-forced-marker-removal/) forced-delete/`t-x-d-d` resurrection (see [niccellular/forcedelete](https://github.com/niccellular/forcedelete)); and [TAK-PER-002](../TAK-PER-002-malicious-datapackage-push/) for `onReceiveImport`/`onReceiveDelete` mission-package abuse plus config/manifest change-detection (CoreConfig FIM).
- Open: can a SIEM reliably reconstruct the disruption-tolerant buffer contents from server telemetry alone, or is host-side mission-store inspection required to know what *will* replay before clients reconnect?
