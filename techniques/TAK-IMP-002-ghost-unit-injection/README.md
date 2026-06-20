---
id: TAK-IMP-002
title: Ghost Unit Injection
tactic: Deception / Impact
status: poc
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky, pytak, takproto]
civ_tooling: true
tooling: [pytak, takproto, adsbcot, aiscot, dronecot]
detectability: medium
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[ADS-B/AIS/GNSS spoof-detection ML (arXiv 1904.09969)](https://arxiv.org/pdf/1904.09969)"
---

# TAK-IMP-002 — Ghost Unit Injection

## Summary
An authenticated client floods the Common Operating Picture with large numbers of
fabricated entities — tracks that correspond to no real person, vehicle, or sensor.
Operators see a screen full of plausible-looking units: phantom hostile ground atoms
(`a-h-G`) seeded near friendly positions to trigger over-reaction, or fake friendly
atoms (`a-f-G`) that dilute the roster and mask real movement. Because civilian sensor
bridges (adsbcot, aiscot, dronecot) emit high-volume, realistically-jittered CoT by
design, an attacker can produce convincing floods with off-the-shelf tooling, degrading
trust in the map and burying genuine SA under noise.

## Preconditions / Required access
- Valid enrolled client cert (P1); no special role, mission ownership, or admin rights.
- The cert authenticates the *connection* on TCP/TLS 8089, but the `uid`, `type`,
  `callsign`, `__group`, and `point` of every emitted event are sender-asserted and are
  **not** bound to the cert. One legitimate cert can therefore mint unlimited distinct
  ghost `uid`s.
- Mesh variant (no cert needed) is possible on the same LAN via UDP multicast
  239.2.3.1:6969, but that is an on-path/RF scenario closer to P0; this page treats the
  authenticated-stream case as the default.

## Attack
The technique abuses the trust assumption that **one authenticated session corresponds
to one real EUD reporting its own position**. TAK Server (and FreeTAKServer / taky /
OpenTAKServer) accept any well-formed CoT event on an authenticated stream and fan it out
to subscribers; there is no server-side check that an event's `uid` was ever enrolled,
that the asserted position is reachable, or that the emitting cert "owns" the entity.

An attacker scripts a CoT producer (pytak / takproto, or simply points a sensor bridge at
a region with no real traffic) and emits a stream of fabricated events:

- **Volume flood:** thousands of unique `uid`s on a tight refresh interval, each a new
  atom. The map becomes unusable; genuine PLI is lost in the clutter; client devices and
  the server broker (RabbitMQ) take load.
- **Targeted deception:** a small number of carefully placed `a-h-G` hostiles next to a
  friendly callsign to provoke a reaction, or `a-f-G` "reinforcements" that don't exist.
- **Realism via bridges:** adsbcot/aiscot replay or fabricate ADS-B/AIS-shaped tracks
  with natural-looking course/speed and GNSS jitter, defeating naive too-clean detectors.

Each ghost is a normal-looking event; the deception is in the *aggregate* (rate, novelty,
roster mismatch) rather than any single malformed field.

### Illustrative artifact (lab-only, fabricated)
```xml
<!-- One of N fabricated hostiles, emitted on TLS 8089 by cert CN=LAB-ALPHA -->
<event version="2.0" uid="GHOST-1138" type="a-h-G"
       time="2026-06-20T12:00:00Z" start="2026-06-20T12:00:00Z"
       stale="2026-06-20T12:02:00Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="42.0" ce="9.0" le="9.0"/>
  <detail>
    <contact callsign="HOSTILE-07"/>
    <__group name="Cyan" role="Team Member"/>
    <track course="180.0" speed="3.5"/>
    <takv device="synthetic" platform="pytak" version="x.y"/>
  </detail>
</event>
<!-- ...looped over GHOST-1139, GHOST-1140, ... at 1 Hz, fresh uid each time -->
```

## Observable artifacts
- **Rate / novelty spike:** the offending cert CN shows a per-cert event rate and, more
  tellingly, a **unique-`uid` creation rate** far above its own baseline. A genuine EUD
  refreshes a small, stable set of `uid`s; a flood mints new ones continuously.
- **Roster mismatch:** the fabricated `uid`s have no corresponding enrolled endpoint.
  `/Marti/api/clientEndPoints` (and the OpenTAKServer `euds` table) lists connected EUDs;
  ghost `uid`s appear in the CoT store (`cot`/`points` tables, `takserver-messaging.log`)
  but never in the endpoint roster. Many distinct `uid`s sharing one source cert/session
  is the core cross-source tell.
- **Cert↔asserted-identity divergence:** all ghosts arrive on a single TLS session, yet
  carry `uid`/`callsign`/`__group` values outside the set historically owned by that cert
  CN (CN==callsign by convention). One cert "is" hundreds of units.
- **Affiliation/type anomalies:** a burst of `a-h-*` hostile atoms originating from an
  *internal* cert, or `a-f-*` friendlies that match no known roster entry.
- **Geometry clustering:** ghosts often appear grid-snapped, co-located, or in implausibly
  dense clusters; `takv`/`how` may be uniform across the whole burst.
- **Server load:** RabbitMQ/broker queue depth and `takserver-messaging.log` write volume
  climb in step with the burst.

## Detection (conceptual)
Primary signal is **rate/volume + novelty anomaly per cert** (theme **T4**,
rate/volume) cross-checked against the **enrolled-endpoint roster** and the
**cert↔callsign/UID/group binding** (theme **T1**, cert/identity binding). For each TLS session keyed by cert
CN, maintain a rolling baseline of event rate and unique-`uid` creation rate; alert when
the session emits a burst of *new* `uid`s, especially `uid`s with no matching enrolled
endpoint, or `a-f-*`/`a-h-*` atoms unmatched to the known roster. The advanced layer
(theme **T3**, injection-cleanliness [OPEN]) tests whether the per-track position series
carries genuine GPS jitter versus scripted regularity — but this is an **open problem** for
CoT and bridge-generated floods defeat it, so it is a secondary, not primary, signal.

```text
# Conceptual, not a shippable rule.
baseline[cert_cn] = rolling(event_rate, unique_uid_rate)   # per-session, e.g. 15-min EWMA
roster = GET /Marti/api/clientEndPoints   # set of enrolled, connected uids

on each cot_event e arriving on session s (cert_cn = s.cert_cn):
    if e.uid not in seen_uids[cert_cn]:
        seen_uids[cert_cn].add(e.uid)
        new_uid_window[cert_cn].push(now)

    new_uid_rate = count(new_uid_window[cert_cn] within last T)
    evt_rate     = count(event_window[cert_cn] within last T)

    score = 0
    if new_uid_rate > k1 * baseline[cert_cn].unique_uid_rate: score += 2   # uid burst
    if evt_rate     > k2 * baseline[cert_cn].event_rate:       score += 1   # volume burst
    if e.uid not in roster:                                    score += 1   # ghost: no EUD
    if affiliation(e.type) in {h} and cert_cn in internal_certs: score += 1 # hostile from inside
    if affiliation(e.type) in {f} and e.callsign not in known_roster: score += 1
    if clustered(e.point, recent_points[cert_cn]) and uniform(e.takv): score += 1

    if score >= 3: raise alert("ghost-unit injection", cert_cn, e.uid, new_uid_rate)
```

**Confounders / false positives:** legitimate sensor bridges (adsbcot/aiscot/dronecot) and
data-feed gateways *are* high-volume, high-novelty single-cert sources — they must be
allowlisted by cert CN, or detection will fire on every flight near an airport. Mission
sync, bulk imports, exercise injects, and a single device legitimately reporting many
attached sensors also inflate unique-`uid` rates. Tune `k1`/`k2` and the roster check per
deployment; `/Marti/api/clientEndPoints` may lag for transient EUDs.

## Mitigations / hardening
- **Bind cert to identity:** enforce (or alert on) CN==callsign and a server-side policy
  that a session may only assert `uid`s/groups it owns; reject hostile atoms from internal
  certs unless explicitly authorized.
- **Per-cert rate limits / quotas** on event and unique-`uid` creation rates at the broker.
- **Roster cross-check:** drop or quarantine events whose `uid` corresponds to no enrolled,
  connected endpoint (with an allowlist for sanctioned bridge/feed certs).
- **Group/channel scoping:** restrict each cert to its assigned `__group`(s) so a flood
  cannot pollute every operator's COP.
- **Operator UX:** flag entities sourced from a single cert that "owns" an implausible
  number of units; surface source-cert provenance in the client.
- **Allowlist and monitor sensor-bridge certs** separately from human EUD certs.

## Notes & open questions
- The GNSS-jitter / injection-cleanliness test is unstudied for CoT; bridge-generated
  floods carry realistic jitter and defeat it. Statistical separation of genuine vs
  synthetic track ensembles is an open research problem — see ADS-B/AIS/GNSS spoof
  detection work ([arXiv 1904.09969](https://arxiv.org/pdf/1904.09969)).
- Relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID hijack /
  position overwrite) — ghost injection is the many-entity, aggregate-effect analogue.
- Relates to [TAK-IMP-006](../TAK-IMP-006-forged-emergency-beacon/) (forged emergency beacon
  / false cancel) — ghosts paired with `b-a-*` alert atoms amplify operator reaction.
- Relates to cert↔UID binding techniques (impersonation via reused `uid`, last-write-wins
  overwrite) and to federation-provenance detection (theme **T6**) when ghosts arrive from a
  rogue federate via [TAK-CMD-002](../TAK-CMD-002-rogue-federation-peer/) (rogue federation
  peer) (P4) rather than a local cert.
- Open question: can per-cert *unique-uid* baselining be made robust to legitimate bursty
  bridges without a maintained allowlist? Likely not without provenance metadata.
