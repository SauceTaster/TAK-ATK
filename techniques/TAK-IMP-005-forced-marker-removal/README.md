---
id: TAK-IMP-005
title: Forced Marker Removal
tactic: Deception / Impact
status: poc
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky]
civ_tooling: true
tooling: [forcedelete, pytak, takproto, node-CoT]
detectability: high
references:
  - "[niccellular/forcedelete (t-x-d-d delete plugin)](https://github.com/niccellular/forcedelete)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
---
# TAK-IMP-005 — Forced Marker Removal

## Summary
A single crafted Common Operating Picture (COP) message makes a marker that any operator
placed — a hazard zone, a casualty point, a friendly unit, a geofence — silently vanish
from every connected client. The adversary either sends a `t-x-d-d` delete event that
*links* the victim's UID (which the server and clients honor with no ownership check) or
re-publishes the victim's UID with `stale <= time` so last-write-wins removes it on arrival.
The operator who placed the marker gets no warning; the icon simply disappears, degrading
shared situational awareness exactly when it matters. A public ATAK plugin
([forcedelete](https://github.com/niccellular/forcedelete)) demonstrates the delete primitive.

## Preconditions / Required access
- Valid enrolled client cert and an established CoT stream on TCP/TLS 8089 (**P1**); no
  special role, mission ownership, or admin rights required.
- Knowledge of the target UID. UIDs are not secret: they ride in every PLI/marker event on
  the shared stream and mesh multicast (239.2.3.1:6969), so any subscriber harvests them
  passively. For deletes the attacker only needs the victim's UID string, not its content.
- Mesh variant (**P0**) is possible on cleartext UDP multicast with no cert at all, but the
  default stream attack is **P1**.

## Attack
Two mechanisms, both abusing the same trust assumption: **CoT mutation/removal is keyed on
the sender-asserted UID, and that UID is never bound to the TLS client cert that delivered
the event.** The cert authenticates the *connection*, not the *content*.

1. **Explicit delete (`t-x-d-d`).** The delete event type carries a `<link uid="<victim>"
   relation="p-p"/>` child naming the marker to remove. TAK Server brokers it to all
   subscribers and clients drop the linked UID from the map. There is no check that the
   deleting cert ever "owned" or created the target UID, so a P1 actor can delete *anyone's*
   marker, including server-pushed mission content. This is precisely what the public
   `forcedelete` plugin automates.

2. **Stale-collapse overwrite.** Every CoT event has `time`, `start`, and `stale`
   timestamps; clients force-remove an event whose `stale` has passed. By re-publishing the
   victim's UID — same `uid`, same `type` — with `stale <= time` (already expired on
   arrival), last-write-wins replaces the live marker with an instantly-dead one, achieving
   removal without ever sending a `t-x-d-d`. This variant evades a detector that only watches
   for delete events.

A burst of either form against a set of harvested UIDs can wipe a category of markers
(e.g., all hazard shapes, all zone drawings (`u-d-*`/`r-*`)) in seconds.

### Illustrative artifact (lab-only, fabricated)
```xml
<!-- Variant 1: explicit forced delete of a victim marker -->
<event version="2.0" uid="GHOST-1138.del" type="t-x-d-d"
       time="2026-06-20T17:00:00Z" start="2026-06-20T17:00:00Z"
       stale="2026-06-20T17:05:00Z" how="h-g-i-g-o">
  <point lat="0.0" lon="0.0" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <link uid="LAB-HAZARD-7" relation="p-p" type="none"/>
    <__forcedelete/>
  </detail>
</event>

<!-- Variant 2: stale-collapse overwrite (no t-x-d-d; same victim uid) -->
<event version="2.0" uid="LAB-HAZARD-7" type="u-d-f"
       time="2026-06-20T17:00:00Z" start="2026-06-20T17:00:00Z"
       stale="2026-06-20T16:59:59Z" how="h-e">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail><remarks>overwrite</remarks></detail>
</event>
```

## Observable artifacts
- **On the wire (8089 / mesh):** `t-x-d-d` events, each carrying a `<link>` to a UID the
  *sending* cert did not originate. For the stale variant: events whose `stale <= time` (or
  `stale <= start`) — a normally nonsensical condition since markers are meant to persist.
- **Server telemetry:** `takserver-messaging.log` shows the delete/overwrite brokered to all
  subscribers; the relational CoT store (OpenTAKServer `cot`/`points` tables) shows a row
  transition to deleted/expired for the victim UID. Correlate the TLS session CN of the
  sender against the CN that historically wrote that UID.
- **Cross-source:** a high-value marker present in prior snapshots disappears with no
  corresponding operator action, and the UID's last writer cert differs from its creating
  cert. Delete *bursts* (many distinct linked UIDs from one cert in a short window) stand out
  against the near-zero baseline rate of legitimate deletes.
- **Provenance mismatch:** `how="h-g-i-g-o"`/`h-e` on a delete that arrived faster or more
  regularly than a human could produce, or a delete whose source cert never sent a PLI for a
  plausible operator persona.

## Detection (conceptual)
The flagship signal is **cert↔UID ownership binding** (T1) applied to removal events,
combined with **type/emergency anomaly** screening (T5) and **replay/stale-time**
checks (T8). Maintain a per-UID ownership map (first-writer cert CN, by convention
CN==callsign). On any `t-x-d-d` resolve the linked UID against that map; a deleter cert that
differs from the owner cert is a cross-actor delete and should alert. Independently, flag any
event where `stale <= time` or `stale <= start`, since that collapses a marker on arrival.
Layer a rate check (T4) for delete/overwrite bursts per cert, and join the disappearance
of high-value UIDs back to the responsible session.

```text
# pseudocode — runs in the CoT broker tap / SIEM enrichment stage
owner = {}                      # uid -> first-writer cert CN
for ev in cot_stream:
    cn = tls_session_cn(ev)     # cert that delivered this event
    owner.setdefault(ev.uid, cn)

    # (a) explicit forced delete with no ownership
    if ev.type == "t-x-d-d":
        for link in ev.detail.links:        # relation="p-p"
            tgt = link.uid
            if owner.get(tgt) and owner[tgt] != cn:
                ALERT("cross-actor delete", deleter=cn,
                      victim_uid=tgt, victim_owner=owner[tgt])
            if rate(cn, "delete", window="60s") > DELETE_BURST:
                ALERT("delete burst", cert=cn)

    # (b) stale-collapse overwrite (no t-x-d-d needed)
    if parse(ev.stale) <= parse(ev.time) or parse(ev.stale) <= parse(ev.start):
        if owner.get(ev.uid) and owner[ev.uid] != cn:
            ALERT("stale-collapse overwrite of foreign uid",
                  writer=cn, uid=ev.uid, owner=owner[ev.uid])
        else:
            WARN("self stale-collapse", uid=ev.uid)   # lower severity

    # (c) cross-check: high-value marker vanished
    if ev.uid in HIGH_VALUE and (ev.type == "t-x-d-d"
                                 or parse(ev.stale) <= parse(ev.time)):
        ALERT("high-value marker removal", uid=ev.uid, by=cn)
```
Detectability is **high**: deletes are rare, structurally distinctive, and the
`stale <= time` predicate is unambiguous. The hard part is sustaining an accurate ownership
map across cert rotation and legitimate hand-offs, not spotting the event.

**Confounders / false positives:** legitimate self-cleanup (an operator deleting their own
stale markers — same cert, no alert), mission owners or admins intentionally pruning shared
content (expected cross-actor deletes that need a **T1** ownership-binding allowlist of
admin/owner CNs), plugin-driven
bulk cleanup tools, server-side TTL expiry that naturally sets short `stale`, and cert
rotation that makes a returning legitimate owner look like a new CN until the ownership map
is reconciled.

## Mitigations / hardening
- **Server-side ownership enforcement:** broker should reject or quarantine `t-x-d-d` and
  same-UID overwrites where the sending cert CN is not the recorded owner (or an
  allowlisted admin/mission-owner). This is the single highest-value control; the protocol
  does not enforce it by default.
- **Reject pathological staleness:** drop inbound events with `stale <= time`/`stale <=
  start` at ingest, or clamp `stale` to a minimum TTL, so the overwrite variant cannot
  silently expire a live marker.
- **Audit + alerting:** ensure `marti_data_access_audit_log` is enabled (its silent
  disabling is itself an anti-forensics signal) and ship delete/overwrite events to the SIEM
  in real time.
- **Mission-layer protection:** keep critical hazards/geofences in a mission with managed
  membership and change logging rather than as free CoT, so deletions are attributable and
  reversible.
- **Soft-delete / undo:** retain a tombstone of removed high-value UIDs so a wrongful delete
  is recoverable and visible to the placing operator instead of vanishing silently.

## Notes & open questions
- Relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID hijack / position
  overwrite) and [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/) (ghost-unit / phantom-track
  injection) — same last-write-wins and UID-not-bound-to-cert root cause — and to
  [TAK-IMP-006](../TAK-IMP-006-forged-emergency-beacon/) (forged emergency beacon / false cancel)
  emergency/alert abuse (the `b-a-*` and `t-x-*` control-event family). The forced-delete and stale-collapse
  variants are duals: one removes by control event, one by mutation, and a complete detector
  must watch both.
- Open question: can a `t-x-d-d` against server-pushed *mission* content desync the mission
  store from client maps, and does the server re-push to restore it? Behavior likely differs
  across TAK Server, OpenTAKServer, FreeTAKServer, and taky and is worth lab characterization.
- Open question: injection-cleanliness (T3, OPEN) is weak here because deletes carry little
  kinematic signal — provenance and ownership remain the strongest discriminators.
