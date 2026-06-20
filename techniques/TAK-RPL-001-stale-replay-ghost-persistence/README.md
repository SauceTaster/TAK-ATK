---
id: TAK-RPL-001
title: Stale Replay Ghost Persistence
tactic: Stale-time & Replay
status: poc
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, goatak]
detectability: medium
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[ADS-B/AIS/GNSS spoof-detection ML (arXiv 1904.09969)](https://arxiv.org/pdf/1904.09969)"
---
# TAK-RPL-001 — Stale Replay Ghost Persistence

## Summary
A unit that has powered off, left the net, or never existed keeps glowing on every
operator's Common Operating Picture (COP) as a live track. The adversary captures a real
client's Position Location Information (PLI) off the shared stream or mesh, then re-emits it —
optionally rewriting `time`/`start`/`stale` far forward — so the marker never goes stale and
last-write-wins keeps it "fresh." A particularly durable variant attaches an `<image>` (or
other oversized) detail that some clients honor so eagerly the `stale` timeout is effectively
ignored, leaving an immortal ghost. The operational effect is a phantom friendly/hostile that
draws attention, distorts force ratios, and survives long after its real source is gone.

## Preconditions / Required access
- Valid enrolled client cert and an established CoT stream on TCP/TLS 8089 (**P1**); no
  special role, mission ownership, or admin rights required. The same cert can both *read*
  (harvest the PLI to replay) and *write* (re-emit it).
- A captured CoT event to replay. UIDs and full PLI are not secret: they ride in every
  position report on the shared stream and on mesh multicast (239.2.3.1:6969), so any
  subscriber records them passively (relates to [TAK-COL-001](../TAK-COL-001-passive-cop-subscription/) /
  [TAK-COL-004](../TAK-COL-004-mesh-multicast-collection/)).
- Mesh/cleartext variant (**P0**) is possible by replaying captured frames onto UDP multicast
  239.2.3.1:6969 with no cert at all (no auth on mesh SA), but the default stream attack is
  **P1**.

## Attack
The technique abuses two stacked trust assumptions. First, **freshness in CoT is
sender-asserted**: a client decides whether a track is live purely from the `time`/`start`/
`stale` fields *in the event*, and those fields are not bound to the TLS client cert that
delivered it nor cross-checked against wall-clock provenance. Second, **last-write-wins on
`uid`**: the most recent event for a `uid` overwrites any prior one, so a replayer who keeps
re-emitting wins the map regardless of whether the genuine source is still transmitting.

1. **Plain replay (keep-alive).** Capture a victim's last PLI and re-publish it verbatim on a
   loop just inside its `stale` interval. The marker never expires because a "fresh" copy
   always arrives first. The real device can be off, jammed, or gone; the COP shows it live.

2. **Time-shifted replay.** Rewrite `time`/`start` to *now* and push `stale` far into the
   future (minutes to hours). One injected event then persists with no further traffic —
   minimal wire footprint, maximal dwell. This is the canonical "ghost persistence" form.

3. **`<image>`/oversized-detail stale-ignore.** Some client builds, when rendering a marker
   that carries a large `<image>` (or a bulky `<detail>` payload), prioritize the rendered
   artifact and effectively **stop honoring the `stale` timeout** for that UID, pinning the
   ghost on the map until manual deletion. This converts a transient replay into a
   sticky, hard-to-clear marker and overlaps with oversized-detail handling
   (relates to [TAK-EVA-002](../TAK-EVA-002-oversized-detail-injection/)).

Because freshness and identity are both attacker-controlled, the same primitive resurrects a
*departed* unit (replay its last good PLI) or fabricates a *never-existed* one (replay a
forged event); see [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/) (ghost-unit / phantom-track
injection) for the pure-fabrication case.

### Illustrative artifact (lab-only, fabricated)
```xml
<!-- Variant 2: time-shifted ghost. time/start = "now", stale pushed hours forward,
     so one event keeps GHOST-1138 alive on the COP with no follow-up traffic. -->
<event version="2.0" uid="GHOST-1138" type="a-f-G-U-C"
       time="2026-06-20T17:00:00Z" start="2026-06-20T17:00:00Z"
       stale="2026-06-20T23:59:59Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <__group name="Cyan" role="Team Member"/>
    <takv device="ANDROID-deadbeef" platform="ATAK-CIV" version="5.x"/>
    <track course="0.0" speed="0.0"/>
    <status battery="100"/>
    <remarks>replayed</remarks>
  </detail>
</event>

<!-- Variant 3: oversized <image> detail to make some clients ignore stale entirely -->
<event version="2.0" uid="GHOST-1138" type="a-f-G-U-C"
       time="2026-06-20T17:00:00Z" start="2026-06-20T17:00:00Z"
       stale="2026-06-20T17:00:05Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <image>BASE64-PLACEHOLDER-AAAA...(large)...</image>
  </detail>
</event>
```

## Observable artifacts
- **On the wire (8089 / mesh):** repeated events for the same `uid` whose `time`/`start` are
  identical or non-monotonic (out-of-order / duplicate generation timestamps), and whose
  `point`/`track` are byte-identical across emissions (a genuine moving or even stationary GPS
  source jitters; an exact-copy replay does not). For the time-shift variant: a `stale - time`
  window far outside the per-type norm (a foot unit normally stales in tens of seconds, not
  hours). For the image variant: an oversized `<detail>`/`<image>` on a position event.
- **Server telemetry:** `takserver-messaging.log` shows the same UID re-brokered at the replay
  cadence; the relational CoT store (OpenTAKServer `cot`/`points` tables) shows clustered or
  duplicate `(uid, time)` rows and an anomalously distant `stale`. Crucially, the **TLS
  session CN** delivering the replay may differ from the CN that historically owned the UID, or
  the UID keeps **refreshing after its owning cert's TLS session has already closed** — the
  device "left" but its marker keeps updating.
- **Cross-source:** the marker persists while the supposed source produces no fresh
  network/RF presence, no battery/status drift, and no plausible motion. Force counts /
  affiliation tallies on the COP exceed the count of currently-connected EUDs.

## Detection (conceptual)
This is primarily a **replay/stale-time anomaly** problem (T8), reinforced by
**cert↔UID/session binding** (T1), **injection-cleanliness / GNSS-jitter** screening
(T3), and **rate/volume** checks (T4). The strongest, cheapest discriminators are
structural: key on `(uid, time, start)` to catch duplicate or out-of-order generation
timestamps, and compute `stale - time` per event, alerting when it sits far outside the
learned per-type distribution or is set implausibly far in the future. The most decisive
cross-layer signal is a **UID that keeps refreshing after its owning cert's TLS session has
closed** — join each CoT event to its live TLS session set and flag updates for sessions that
no longer exist. Layer an injection-cleanliness test: genuine PLI carries GPS jitter, so an
exactly-repeated `point` (zero positional variance across N emissions) on a track that claims
to be live is suspicious.

```text
# pseudocode — CoT broker tap / SIEM enrichment stage
seen   = {}                       # uid -> list of (time, start, point) recently observed
owner  = {}                       # uid -> first-writer cert CN
live_sessions = current_tls_sessions()      # set of open CN sessions, refreshed continuously

for ev in cot_stream:
    cn = tls_session_cn(ev)
    owner.setdefault(ev.uid, cn)

    # (a) duplicate / out-of-order generation timestamp = replay tell
    if (ev.time, ev.start) in {(t, s) for (t, s, _) in seen.get(ev.uid, [])}:
        ALERT("duplicate (uid,time) — replay", uid=ev.uid, cn=cn)
    if ev.time < last_time(seen, ev.uid):
        ALERT("out-of-order time on uid", uid=ev.uid, cn=cn)

    # (b) stale window far outside per-type norm / set into the far future
    window = parse(ev.stale) - parse(ev.time)
    if window > stale_norm[ev.type].p99 * STALE_FACTOR or window > MAX_PLAUSIBLE_STALE:
        ALERT("over-long stale (ghost persistence)", uid=ev.uid, window=window)

    # (c) uid refreshing after its OWNING cert session ended
    #     (skip allowlisted relay/federation ingest channels, which legitimately re-broker)
    if (owner[ev.uid] not in live_sessions
            and is_refreshing(ev.uid)
            and cn not in ALLOWLISTED_RELAY_CNS):
        ALERT("uid updates after owning TLS session closed", uid=ev.uid, owner=owner[ev.uid])

    # (d) injection-cleanliness: zero positional jitter on a "live" track
    pts = [p for (_, _, p) in seen.get(ev.uid, [])] + [ev.point]
    if len(pts) >= JITTER_N and positional_variance(pts) == 0 and not is_static_type(ev.type):
        WARN("too-clean PLI — possible scripted replay", uid=ev.uid)

    # (e) oversized image/detail on a position event (stale-ignore variant)
    if ev.has_position and detail_bytes(ev) > DETAIL_MAX:
        WARN("oversized detail on PLI", uid=ev.uid, bytes=detail_bytes(ev))

    record(seen, ev)
```
Detectability is **medium**: the timestamp and stale-window predicates are crisp and the
"refresh after session close" join is high-confidence, but a careful adversary defeats the
cheap tells by rewriting `time`/`start` to *now* each loop (defeating duplicate detection) and
adding synthetic jitter (defeating the variance test). The injection-cleanliness angle is the
deepest discriminator but is **an open problem for CoT** — jitter/periodicity baselines have
not been characterized for TAK PLI the way they have for ADS-B/AIS spoof detection.

**Confounders / false positives:** legitimately long-lived markers (drawn shapes `u-d-*`,
geofence/zone shapes `u-d-*`/`r-*`, deliberately long-stale reference points) naturally carry large `stale`
windows and must be excluded by type; static or docked devices report near-identical
positions and can read as "too clean"; client clock skew and NTP drift produce benign
out-of-order timestamps; planned cert rotation makes a returning legitimate device look like a
new CN until the ownership map reconciles; and store-and-forward / federation buffering can
legitimately re-broker an event after the source session dropped.

## Mitigations / hardening
- **Clamp and sanity-check `stale` at ingest:** reject or clamp `stale - time` to a per-type
  maximum so a single event cannot pin a foot-unit ghost for hours; this neutralizes the
  time-shift variant server-side.
- **Bound `<detail>`/`<image>` size on position events** and ensure clients always honor
  `stale` regardless of attached media, so the oversized-image stale-ignore behavior cannot
  create sticky ghosts (shared hardening with [TAK-EVA-002](../TAK-EVA-002-oversized-detail-injection/)).
- **Bind freshness to the session:** have the broker expire/withdraw a UID's marker when the
  owning TLS session closes, and refuse to re-broker that UID from a different cert without
  explicit hand-off — directly defeats "refresh after session close."
- **Server-side ownership enforcement (T1):** quarantine same-UID writes whose sending
  cert CN is not the recorded owner (or an allowlisted relay), so a captured PLI cannot be
  resurrected by a foreign cert.
- **Audit + alerting:** keep `marti_data_access_audit_log` enabled (its silent disabling is
  itself an anti-forensics signal) and ship per-UID re-emission rates and stale-window
  outliers to the SIEM.

## Notes & open questions
- Relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID hijack / position
  overwrite) and [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/) (ghost-unit / phantom-track
  injection) — same last-write-wins + UID-not-bound-to-cert root cause; this technique is the
  *time-axis* sibling (persistence via freshness control rather than position control). The
  inverse primitive is [TAK-IMP-005](../TAK-IMP-005-forced-marker-removal/) (forced marker removal
  via `stale <= time`); together they show
  `stale` is a two-way weapon — collapse it to delete, inflate it to immortalize.
- Open question: exactly which civilian client builds (ATAK-CIV, iTAK, WinTAK-CIV) and which
  versions exhibit the `<image>`/oversized-detail stale-ignore behavior, and whether it is a
  render-cache artifact or a parsing path that drops the timeout — worth lab characterization
  across builds.
- Open question (T3): can a per-uid GNSS-jitter / periodicity model reliably separate
  replayed PLI from genuine PLI for CoT? This is unstudied; the ADS-B/AIS literature
  ([arXiv 1904.09969](https://arxiv.org/pdf/1904.09969)) suggests it is feasible but the CoT
  baselines do not yet exist.
