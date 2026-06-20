---
id: TAK-CMD-003
title: Federated Group Mapping Abuse
tactic: Lateral Movement / Command & Control
status: theoretical
coverage: detection-only
position: P4
components: [TAK Server, federation, CoreConfig.xml, groups/RBAC, COP]
civ_tooling: true
tooling: [TAK Server, OpenTAKServer]
detectability: low
references:
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
---
# TAK-CMD-003 — Federated Group Mapping Abuse

## Summary
A federated peer's inbound traffic is bridged into local groups by the receiving server's federation policy. By influencing the **remote→local group mapping** (the federate's advertised group set, plus the local `outboundGroup`/`autoGroup`/`filtergroup` configuration), a rogue or compromised federate can cause its CoT to land in a **high-visibility local group** rather than a quarantined federate group. The operator effect on the COP is that tracks, GeoChat, and alerts injected from across a federation boundary appear **as if they originated from a trusted local group** — widening cross-domain data exposure and laundering the provenance of injected markers. This is primarily a **design/configuration risk**; there is no known public PoC.

## Preconditions / Required access
- **P4 (rogue / compromised federate):** the adversary controls one end of a federation link (a peer TAK Server reachable on the federation ports 9000/9001/9100–9103) that the victim server has already configured and trusted. The federate's outbound CA is in the victim's `fed-truststore.jks`.
- No authenticated *client* cert on the victim server is required — the trust abused here is **federation-level**, not client-level. The connection cert authenticates the *federate peer*, not the group semantics it asserts.
- Optionally **P3** on the victim server (config write to `CoreConfig.xml`) makes the mapping abuse trivial and silent; the pure-P4 variant relies on the federate advertising a favorable group set that the victim's policy accepts.

## Attack
Federation moves CoT between servers and must decide **which local group(s)** an inbound event joins. In TAK Server this is governed by the federation `<federate>` policy and the group-mapping rules (inbound group filters, `outboundGroup`, and auto-grouping behavior); OpenTAKServer exposes analogous federate/group plumbing. The mapping is the trust boundary: a *quarantine* design pins all inbound federate CoT to a dedicated, low-trust federate group, whereas a *bridged* design maps the remote group name onto a same-named or operator-facing local group.

The abuse targets the assumption that **the remote group identity is meaningful and benign**. Two levers:

1. **Group-name collision / relabel.** The federate advertises (or is mapped into) a group whose local name matches a high-visibility operational group (e.g. a `__group` the COP renders prominently). Inbound hostile-atom or PLI CoT then renders inside that group, inheriting its visibility and trust, and the `__group` detail on the event reads as a *local* affiliation to downstream clients.
2. **Scope widening via `outboundGroup`/`autoGroup`/`filtergroup`.** Loosening the inbound filter or pointing `autoGroup` at a broad local group causes federate CoT that *should* have been dropped or quarantined to fan out to many local subscribers, broadening cross-domain leakage in both directions (local PLI also flows *out* to the federate).

Because `uid`, `callsign`, `type`, and `__group` are all **sender-asserted** (the federation cert binds the *peer connection*, not these fields), the federate can also set a `__group` detail consistent with the laundered local group, so an injected `a-h-G` marker or a spoofed `b-a-o-opn` (troops-in-contact) appears to belong to a trusted local team rather than to a foreign federate.

### Illustrative artifact (lab-only, fabricated)
CoT arriving over the federation link, asserting a local-looking group after a favorable mapping:

```xml
<event version="2.0" uid="GHOST-1138" type="a-h-G"
       time="2026-06-20T12:00:00Z" start="2026-06-20T12:00:00Z"
       stale="2026-06-20T12:05:00Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="100.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <!-- asserted to look local; actually delivered via the federate channel -->
    <__group name="OperationsMain" role="Team Member"/>
    <remarks>injected via federate; laundered into local group</remarks>
  </detail>
</event>
```

Fabricated `CoreConfig.xml` fragment showing the widened mapping (lab-only):

```xml
<federation>
  <federate name="LAB-PEER-FED" id="deadbeef-fed">
    <!-- quarantine would pin inbound to a single low-trust group; -->
    <!-- instead inbound is auto-grouped onto a high-visibility local group -->
    <inboundGroup remote="FedZone" local="OperationsMain"/>
    <outboundGroup>OperationsMain</outboundGroup>
    <autoGroup>true</autoGroup>
  </federate>
</federation>
```

## Observable artifacts
- **On the wire / federation telemetry:** the per-connect **group-exchange list** a federate advertises (the remote group set negotiated at federation handshake) — and any change to it across reconnects. Inbound CoT on the federation ports (9000/9001/9100–9103) whose resulting local `__group` differs from the historical quarantine group for that federate.
- **Server telemetry / config:** changes to `<federate>`, `<inboundGroup>`/`outboundGroup`/`autoGroup`/`filtergroup` in `CoreConfig.xml`; federation logs recording group mappings applied per connection; `takserver-messaging.log` source-channel tags showing federate-origin events delivered into a non-federate group.
- **Cross-source / COP:** **sudden appearance of federated-origin CoT in a local group that has never previously carried federate-sourced events** — the flagship signal. Also: a stable local group whose membership/affiliation mix shifts (new `uid`s with no prior client-cert session, `a-h-*` atoms or `b-a-*` alerts appearing in an operator group), and **bidirectional fan-out** (local PLI now egressing to a federate that previously received none).
- **Provenance mismatch:** events whose `__group`/`callsign` read as local but whose **delivery channel is the federate** — a federation-provenance tag that disagrees with the asserted group.

## Detection (conceptual)
Treat federation provenance as a first-class label on every CoT event and compare the **delivered local group** against the **expected mapping** for the source federate. The core logic: per federate, learn the historical set of local groups its CoT lands in; alert when inbound federate CoT appears in a group **outside that learned set**, when the negotiated remote-group list changes, or when the mapping config changes. Combine **federation-provenance** (T6), **mission/config change detection** (T7) on `CoreConfig.xml`/`fed-truststore.jks`, and **type/affiliation/emergency anomalies** (T5) for hostile atoms or `b-a-*` alerts arriving via federation.

```pseudocode
on federate_connect(fed):
    advertised = fed.remote_group_list           # negotiated at handshake
    if advertised != baseline_remote_groups[fed.id]:
        alert("federate remote-group set changed", fed.id, diff(...))
    record(advertised)

on config_change("CoreConfig.xml"):              # FIM, T7
    if changed_keys ∩ {inboundGroup, outboundGroup, autoGroup, filtergroup, federate}:
        alert("federation group-mapping config changed", changed_keys)

on cot_event(e):
    if e.source_channel == FEDERATE:
        fed = e.source_federate
        local_grp = e.delivered_local_group       # not the asserted __group
        seen = federate_group_history[fed.id]
        if local_grp not in seen:
            alert("federate CoT in new local group", fed.id, local_grp)   # flagship
        if asserted_group(e) != local_grp:
            alert("provenance/group mismatch (laundering)", e.uid)
        if e.type startswith "a-h-" or e.type startswith "b-a-":
            alert("hostile/alert atom via federation", e.uid, e.type)
        update(federate_group_history[fed.id], local_grp)
```

**Confounders / false positives:** legitimate federation policy changes during exercises or new partner onboarding (a *new* local group for a federate is expected then); operator-driven re-grouping; cold-start with no baseline (every group looks "new" until history accumulates); shared/overlapping group-name conventions across partner servers that legitimately collide. Suppress during change windows and require the provenance/group mismatch signal (not just "new group") before treating as malicious.

## Mitigations / hardening
- **Quarantine by default:** pin all inbound federate CoT to a dedicated low-trust federate group; never auto-map a remote group onto an operator-facing local group by name. Avoid `autoGroup` on operational groups.
- **Explicit, least-privilege mappings** in `CoreConfig.xml`; review `outboundGroup`/`inboundGroup`/`filtergroup` so local PLI does not silently egress to federates.
- **FIM** on `CoreConfig.xml`, `fed-truststore.jks`, and federation policy; alert on any `<federate>`/group-mapping edit.
- **Curate the federation truststore:** minimal, audited set of federate CAs; rotate and remove stale peers so a single compromised federate cannot silently rejoin.
- **Render provenance:** where the client/server can, surface federate-origin on COP markers so a laundered `__group` cannot fully masquerade as local.

## Notes & open questions
- Detectability is **low** because the abused trust is configuration-level and the malicious events are otherwise schema-valid; the strongest signal is the *cross-source* "federate CoT in a previously-federate-free group," which depends on having clean per-federate group history.
- The federation handshake's remote-group exchange is under-documented publicly for the civilian server; capturing and baselining it is an **open instrumentation problem**.
- Relates to [TAK-DEC-001](../TAK-DEC-001-callsign-uid-impersonation/) (sender-asserted `__group`/identity not bound to cert) — the same unbound-`__group` weakness is the laundering primitive here. Cross-domain emergency/hostile injection via this path overlaps T5 alerts (`b-a-o-opn`, `a-h-G`). Config-tamper aspects overlap any technique covered by FIM T7.
