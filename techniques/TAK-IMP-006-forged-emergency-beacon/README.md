---
id: TAK-IMP-006
title: Forged Emergency Beacon
tactic: Deception / Impact
status: poc
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky, pytak]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, ATAK-CIV]
detectability: high
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
---
# TAK-IMP-006 — Forged Emergency Beacon

## Summary
A holder of any enrolled client cert can emit emergency events — `b-a-o-tbl` (911), `b-a-o-opn` (troops-in-contact), or `b-a-o-pan` (pan/ring-the-bell) — for a UID and location of their choosing, painting a red emergency marker on every connected operator's COP and (depending on client config) triggering audible alarms and auto-zoom. Because emergencies are sticky SA that a TAK Server re-sends to every new joiner, a single forged beacon can keep alarming the entire net until explicitly cancelled. The inverse is just as damaging: forging `b-a-o-can` silently clears a *genuine* distress call, so a real operator's 911 vanishes from everyone's screen. Net effect: the operator's trust in the emergency channel — the highest-priority signal on the COP — is inverted, producing either alarm fatigue or a suppressed real emergency.

## Preconditions / Required access
- Valid enrolled client cert and an open mutual-TLS stream to TAK Server CoT on 8089 (**P1**); no special role, mission ownership, or admin rights required.
- Alternatively, on a meshed deployment, the ability to put frames onto UDP multicast `239.2.3.1:6969` (**P0**, no auth at all) reaches all mesh peers directly.
- The attacker needs only to *assert* a `uid`, `callsign`, `point`, and an emergency `type` in a CoT event. None of those fields is bound to the client cert; the cert authenticates the *connection*, not the content (the core trust assumption abused here, shared with [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/)/[TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/)).

## Attack
TAK clients treat the `b-a-*` ("bits — alert") type family as the emergency subsystem. ATAK's emergency tool emits `b-a-o-tbl` when an operator hits 911, `b-a-o-opn` for troops-in-contact, `b-a-o-pan` for pan/ring-the-bell, and `b-a-o-can` to cancel an active emergency. The server and peer clients route these with elevated priority and render them as a flashing, color-coded marker with an attention-grabbing UI treatment.

The abuse is that an emergency event is an ordinary CoT event with a special `type`. The originating client decides the `uid` (which UID is "in distress"), the `callsign` in `<detail><contact>`, and the `<point>` coordinates. Nothing in the schema or the server pipeline cross-checks those sender-asserted fields against the TLS cert CN that owns the stream. So an authenticated peer can:

1. **Fabricate distress** — send `b-a-o-tbl`/`b-a-o-opn`/`b-a-o-pan` for an arbitrary UID at an arbitrary point, dropping a false 911 anywhere on the map.
2. **Self-resending nuisance** — give the event a far-future `stale` (or re-emit on a timer). Emergencies persist in the server's SA state and are pushed to every new client that joins, so the alarm follows the net around and survives client restarts until cancelled.
3. **Silent cancel of a real alert** — send `b-a-o-can` carrying the *victim's* UID. Because the canceling event is also unbound to the cert, the server/clients clear the genuine emergency raised by a different operator. The true 911 disappears with no audit-visible link back to the attacker beyond the raw CoT.
4. **UID hijack / last-write-wins** — because the latest event for a `uid` overwrites the prior one, the attacker can also flip a victim's live PLI UID into emergency state (relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/)).

### Illustrative artifact (lab-only, fabricated)
Forged troops-in-contact for a UID the sender does not own (fabricated values):
```xml
<event version="2.0" uid="GHOST-1138" type="b-a-o-opn"
       how="h-e" time="2026-06-20T12:00:00Z"
       start="2026-06-20T12:00:00Z" stale="2026-06-20T18:00:00Z">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <__group name="Cyan" role="Team Member"/>
    <emergency type="911 Alert">LAB-ALPHA</emergency>
    <remarks>fabricated lab beacon — not a real emergency</remarks>
  </detail>
</event>
```
Silent cancel of a genuine alert raised by a different operator (fabricated values):
```xml
<event version="2.0" uid="GHOST-1138" type="b-a-o-can"
       how="h-e" time="2026-06-20T12:01:00Z"
       start="2026-06-20T12:01:00Z" stale="2026-06-20T12:06:00Z">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <emergency cancel="true">LAB-ALPHA</emergency>
    <link uid="GHOST-1138" relation="p-p"/>
  </detail>
</event>
```
(No runnable injector is shown here; lab PoCs live elsewhere in the repo.)

## Observable artifacts
- **On the wire / mesh:** `b-a-*` events on the 8089 stream or as `0xbf`-framed protobuf on `239.2.3.1:6969`. Emergency events are individually rare in normal operation, so each is high-signal. A `b-a-o-can` that is not preceded by a matching raise from the *same* originating identity is the cleanest tell.
- **Server telemetry:** `takserver-messaging.log` records the inbound CoT and the originating connection; correlating the asserted `uid`/`callsign` against the TLS cert CN of that session reveals the binding violation. OpenTAKServer's relational CoT store (`cot`/`euds`/`points` tables) lets you reconstruct the full raise→cancel sequence and the cert that produced each row.
- **Cross-source:** an emergency `uid` whose ordinary PLI stream is being published by a *different* cert session (or no session at all) is anomalous — a UID cannot legitimately be "in distress" from a cert that never owns its position reports.
- **Frequency / pairing:** emergencies per cert per window above the deployment baseline; raises that are never matched by a cancel (lingering forced beacons); cancels with no matching prior raise.
- **Field tells:** machine-grade `how="m-g"` on an event a human supposedly raised, grid-snapped/zero coordinates, `ce/le` sentinel values, or a `stale` far beyond the emergency norm (the self-resend trick).

## Detection (conceptual)
Treat the entire `b-a-*` family as always-alert, low-volume, high-priority telemetry — every event is worth a look. The flagship signal is **cert ↔ callsign/UID binding** (T1): join each emergency event to its TLS session and verify the asserted `uid`/`callsign`/`__group` falls inside the set historically owned by that cert CN (by convention CN == callsign). For cancels, additionally require that the *same identity space* raised the alert being cancelled — a cancel from a cert that never raised the matching beacon is the strongest single indicator. Layer on **rate/volume** (T4) for emergency frequency, **emergency/affiliation anomalies** (T5) since this whole family is in-scope, and **replay/stale** (T8) for the far-future-`stale` self-resend pattern.

```text
on cot_event e with tls_session s:
    if e.type startswith "b-a-":
        owner = cert_identity(s)                    # CN of the client cert
        owned = historical_identities[owner]        # uids/callsigns this CN has owned

        # (1) binding: emergency asserted for a uid/callsign this cert never owned
        if e.uid not in owned.uids or e.callsign not in owned.callsigns:
            alert("forged emergency: asserted id outside cert ownership", e, s)

        if e.type == "b-a-o-can":
            raise = find_open_emergency(e.uid)       # the alert being cancelled
            # (2) cancel of an alert this cert did not raise
            if raise is None:
                alert("cancel with no matching raise", e, s)
            elif cert_identity(raise.session) != owner:
                alert("cancel of another cert's emergency", e, s)
            else:
                close_emergency(e.uid)
        else:
            register_open_emergency(e.uid, owner, e.time)

        # (4) frequency anomaly
        if emergency_rate(owner, window="1h") > baseline(owner) * K:
            alert("anomalous emergency frequency", owner)

# sweep: beacons that never received a cancel and outlive normal emergency duration
periodically:
    for em in open_emergencies where (now - em.raised) > stale_norm:
        alert("lingering / self-resending emergency", em)
```

**Confounders / false positives:** legitimate emergencies are genuinely rare and *should* fire the "high-signal" path — tune so analysts treat `b-a-*` as triage-worthy, not auto-malicious. A real operator may raise an alert from a freshly issued cert (no history → false binding alert); shared-device or role-handoff workflows can legitimately produce a callsign on a new cert; and a team lead or dispatcher canceling a subordinate's emergency is a normal pattern in some SOPs, which will trip the "cancel of another cert's emergency" rule unless those roles are allow-listed.

## Mitigations / hardening
- **Bind identity to cert at the server.** Enforce (or alert on) `uid`/`callsign`/`__group` consistency with the authenticated cert CN; reject or quarantine emergency events whose asserted identity is outside the cert's owned set. This is policy the stock pipeline does not enforce.
- **Govern cancels.** Require that `b-a-o-can` originate from the same identity that raised the beacon, or from an explicitly allow-listed dispatcher/role; never let an arbitrary peer clear another operator's distress.
- **Scope emergency `stale`.** Clamp or flag emergency events with `stale` far beyond the deployment norm to defeat the self-resend persistence trick.
- **Keep the audit trail honest.** Ensure `marti_data_access_audit_log` is enabled (its silent disabling is itself an anti-forensics signal); retain `takserver-messaging.log` long enough to reconstruct raise→cancel chains.
- **Operator discipline.** Train operators that an emergency may be forged; require voice/secondary-channel confirmation before standing down on a `b-a-o-can`, and before reacting to a `b-a-o-tbl` from an unexpected UID.

## Notes & open questions
- Closely related to [**TAK-IMP-001**](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID hijack / position overwrite) and [**TAK-IMP-002**](../TAK-IMP-002-ghost-unit-injection/) (ghost-unit / phantom-track injection): all three exploit the same unbound sender-asserted fields. The emergency family just makes the impact loud and high-priority.
- Relates to [**TAK-IMP-005**](../TAK-IMP-005-forced-marker-removal/) (forced marker removal via `t-x-d-d`) as another "silent removal" primitive — a forged `b-a-o-can` and a `t-x-d-d` both make something a defender cares about disappear without the originator's consent.
- Open: there is no public study of GNSS-jitter / injection-cleanliness (T3, OPEN) applied to emergency-event coordinates specifically; a too-clean or grid-snapped emergency `point` is a plausible but **unstudied** discriminator for scripted vs. human-raised beacons.
- Open: mesh-only (`239.2.3.1:6969`) deployments have no server to enforce cert↔identity binding at all, so detection there collapses to **network/transport fingerprinting** (T9) of the injector vs. genuine clients.
