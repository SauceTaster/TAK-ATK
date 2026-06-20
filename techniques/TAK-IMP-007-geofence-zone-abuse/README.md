---
id: TAK-IMP-007
title: Geofence Zone Abuse
tactic: Deception / Impact
status: theoretical
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, forcedelete]
detectability: medium
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[niccellular/forcedelete](https://github.com/niccellular/forcedelete)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[ADS-B/AIS/GNSS spoof-detection ML (arXiv 1904.09969)](https://arxiv.org/pdf/1904.09969)"
---
# TAK-IMP-007 — Geofence Zone Abuse

## Summary
A geofence in the COP is two cooperating objects: a zone/shape drawing (`u-d-*` / `r-*`) and the
`b-a-g` breach alerts that reference it. Because every field of both is sender-asserted and zone
events are reconciled last-write-wins by `uid`, an authenticated client can make the operator's map
lie about restricted space: fabricate `b-a-g` "geofence breach" alerts that never happened, silently
shrink/move/delete a real no-go zone so genuine incursions go un-alerted, or drag a restriction
polygon over friendly units so the COP marks safe ground as forbidden. The effect is operator
distraction, alert fatigue, and misrouted movement decisions driven by a manipulated boundary.

## Preconditions / Required access
- Valid enrolled client cert and an active mutual-TLS CoT stream on TCP/TLS 8089 (**P1**); no special
  role is required to publish drawings, shapes, or `b-a-*` events.
- The X.509 client cert authenticates the *connection* only. The `uid`, `callsign`, `type`,
  geometry, and any `<link>` to a referenced fence are not bound to the cert, so a P1 client may
  emit zone events and breach alerts attributed to itself or, via reused `uid`s, mutate zones it did
  not create.
- Silent delete/resize of an *existing* fence assumes the attacker can learn the target zone's `uid`
  (it is broadcast to every subscriber on the data feed), then last-write-wins lets a same-`uid`
  re-publish overwrite it. A `t-x-d-d` delete (see [forcedelete](https://github.com/niccellular/forcedelete))
  removes it outright.

## Attack
Three abuses share one root trust assumption: **the COP treats zone geometry, zone identity, and
breach assertions as authoritative because they arrived on an authenticated stream**, even though
none of those values are cert-bound.

1. **Spurious breach injection.** Publish `b-a-g` events that claim a geofence has been crossed. The
   alert renders and (depending on client) plays an audible/visual cue. The breach can reference a
   real fence `uid` or a non-existent one; many clients surface the alert regardless. A burst of
   these produces alert fatigue and can mask a real event.
2. **Silent fence mutation (resize/move/delete).** Re-publish a `u-d-*`/`r-*` shape using the
   *victim fence's existing `uid`* with altered `<link>` vertices (shrunk, displaced, or collapsed),
   or send `t-x-d-d` to delete it. Last-write-wins means the newest event by `time` silently
   replaces the operator's restriction; subsequent genuine incursions fall outside the now-moved
   boundary and never trigger `b-a-g`.
3. **No-go polygon over friendlies.** Create a new `r-*`/`u-d-*` restriction polygon whose vertices
   enclose friendly `a-f-*` units, optionally styled as hostile/danger. Operators reading the COP
   treat the friendly-occupied ground as forbidden and may reroute around it.

The defender's hardest case is (2): a same-`uid` overwrite from a *different* cert than the original
author is indistinguishable from a legitimate edit unless the server records zone provenance.

### Illustrative artifact (lab-only, fabricated)

A spurious breach alert referencing a fence by `uid` (note `how="m-g"` falsely claiming machine/GPS
provenance for a hand-crafted event):

```xml
<event version="2.0" uid="GHOST-1138-BAG" type="b-a-g"
       time="2026-06-20T12:00:00Z" start="2026-06-20T12:00:00Z"
       stale="2026-06-20T12:05:00Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <link uid="ZONE-LAB-ALPHA-01" relation="p-p"/>
    <contact callsign="LAB-ALPHA"/>
    <remarks>GEOFENCE BREACH</remarks>
  </detail>
</event>
```

A silent resize of an existing fence by reusing its `uid` with collapsed geometry (a later `time`
wins; the polygon shrinks to a sliver and stops alerting):

```xml
<event version="2.0" uid="ZONE-LAB-ALPHA-01" type="u-d-f"
       time="2026-06-20T12:01:00Z" start="2026-06-20T12:01:00Z"
       stale="2026-06-21T12:01:00Z" how="h-e">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <link point="12.3456,-98.7654"/>
    <link point="12.3457,-98.7654"/>
    <link point="12.3457,-98.7653"/>
    <contact callsign="ANDROID-deadbeef"/>
    <remarks>(no-op resize)</remarks>
  </detail>
</event>
```

## Observable artifacts
- **On the wire (8089 stream / 239.2.3.1:6969 mesh):** `b-a-g` events, especially in bursts or with
  degenerate `ce`/`le` sentinel values; `t-x-d-d` deletes carrying a `<link>` to a zone `uid`;
  repeated same-`uid` `u-d-*`/`r-*` events with changing vertex sets. Injector framing differs from
  genuine clients (`0xbf` magic on cleartext/mesh; pytak/takproto/goatak TLS fingerprint vs ATAK
  JA3 — see T9 (network/transport fingerprinting), ../../docs/DETECTION-THEMES.md).
- **Zone lifecycle:** a fence `uid` whose geometry, author cert, or existence changes — created by
  one cert CN and later moved/resized/deleted by a *different* cert CN.
- **Referential inconsistency:** a `b-a-g` breach whose `<link uid>` points to no currently-active
  fence, or whose breach `point` is geometrically *inside* the referenced polygon when the alert
  claims a crossing — or no breaching track is anywhere near the boundary at that `time`.
- **Server telemetry:** `takserver-messaging.log` ingest of the above; the relational CoT store
  (OpenTAKServer `cot`/`points` tables) holds the geometry history needed to diff resize/move; a
  silently-disabled `marti_data_access_audit_log` is itself an anti-forensics signal.
- **Provenance mismatch:** `how="m-g"` (machine/GPS) on a `b-a-g` that is in fact hand-entered, and
  alerts/zone edits from a cert CN whose `callsign` (CN==callsign by convention) never historically
  owned that zone `uid`.

## Detection (conceptual)
Treat the geofence as a stateful object and reconcile every breach against live zone state and the
referenced track's actual position. Anchor on **T1** (cert<->callsign/UID/group binding — zone authorship),
**T5** (type/affiliation/emergency anomalies — all `b-a-*` and `t-x-d-d`), **T2** (kinematic plausibility —
breach point vs. polygon vs. track), and **T4** (rate/volume anomalies — breach bursts).

```pseudocode
state zones[uid] = { author_cn, polygon, last_time, alive }

on CoT(ev, cert):
  if ev.type in {u-d-*, r-*}:                       # zone create / edit
     z = zones[ev.uid]
     if z exists and cert.cn != z.author_cn:        # T1: cert<->uid binding
        ALERT("zone mutated by non-owner cert", ev.uid, cert.cn)
     if z exists and area(ev.polygon) << area(z.polygon):
        ALERT("zone collapse/shrink", ev.uid)       # silent resize
     upsert zones[ev.uid] (last-write-wins on ev.time)

  if ev.type == t-x-d-d and target(ev) in zones:    # explicit delete
     if cert.cn != zones[target].author_cn:
        ALERT("non-owner geofence delete", target, cert.cn)

  if ev.type == b-a-g:                               # breach assertion
     z = zones[ link_uid(ev) ]
     if z is null or not z.alive:
        ALERT("breach references no active fence", ev)
     else if point_inside(ev.point, z.polygon):     # claims crossing but inside
        ALERT("breach geometry inconsistent with fence", ev)
     else:
        trk = track_position_at(ev.detail, ev.time)  # referenced unit's real pos
        if trk exists and not near_boundary(trk, z.polygon, tol):
           ALERT("breach inconsistent with track position", ev)  # kinematic
     bump per_cert_rate(cert); if burst(cert, b-a-g): ALERT("breach-alert burst")
```

Also FIM the zone history in the CoT store so a resize/move leaves a diff trail, and flag `how="m-g"`
on `b-a-g` events that lack a corroborating machine track.

**Confounders / false positives:** legitimate collaborative editing of a shared zone (different
operator, different cert, edits the same `uid`); genuine rapid breaches when a unit walks a boundary
(true bursts); legitimate fence deletion/cleanup at mission end; coarse `ce`/`le` on real
low-accuracy fixes; clock skew producing out-of-order `time`. Tune `near_boundary` tolerance to GPS
error and treat single non-owner edits as low-severity unless paired with geometry collapse or a
breach-suppression gap.

## Mitigations / hardening
- Maintain a server-side **zone ownership ledger** (first-author cert CN per zone `uid`) and require
  edits/deletes to match it, or quarantine cross-cert mutations for review.
- Keep `marti_data_access_audit_log` enabled and alert on its disablement; persist full zone
  geometry history so resize/move is diffable.
- Reconcile `b-a-g` server-side against live zone geometry and the referenced track before surfacing
  to operators; drop breaches that reference dead/absent fences.
- Constrain who may publish `b-a-*` and `t-x-d-d` via group/role policy where the deployment supports
  it; on civilian servers that cannot, lean on detection.
- Prefer authenticated transports; do not run safety-relevant geofences over unauthenticated mesh
  multicast (239.2.3.1:6969).

## Notes & open questions
- The same-`uid` overwrite and explicit-delete primitives are shared with
  [TAK-IMP-005](../TAK-IMP-005-forced-marker-removal/) (forced marker removal) and the `t-x-d-d`
  force-delete technique; geofence abuse is that primitive applied to safety-critical zone objects.
- Spurious `b-a-g` injection relates to broader emergency/alert-spoofing (`b-a-o-*`) techniques —
  same trust gap (alerts are sender-asserted), different payload.
- **Open problem:** distinguishing a malicious silent resize from legitimate collaborative editing
  without server-enforced zone ownership is unsolved on civilian TAK servers that lack per-object
  authorization; T3 (injection-cleanliness, OPEN) is likewise unstudied for synthetic `b-a-g`
  bursts. Both are candidates for empirical work against fabricated lab traffic.
