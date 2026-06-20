---
id: TAK-IMP-004
title: Track Teleportation Kinematics
tactic: Deception / Impact
status: poc
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky, pytak]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, cotlib]
detectability: high
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[Stevenson et al., Cursor on Target sensor network (PMC3615829)](https://pmc.ncbi.nlm.nih.gov/articles/PMC3615829/)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[cotlib (Go, validation)](https://github.com/NERVsystems/cotlib)"
  - "[Security of ADS-B (Strohmeier et al., arXiv 1307.3664)](https://arxiv.org/abs/1307.3664)"
  - "[ADS-B/AIS/GNSS spoof-detection ML (arXiv 1904.09969)](https://arxiv.org/pdf/1904.09969)"
---

# TAK-IMP-004 — Track Teleportation Kinematics

## Summary
A track on the Common Operating Picture appears to jump across the map between successive position reports, implying a speed or acceleration no real platform of its type could achieve. The operator sees a unit "teleport" — or worse, the unit moves smoothly along a fabricated path while its declared `track` speed/course tells a different story than the position deltas. The attacker inflates `ce`/`le` (circular/linear error) on each point so the rendered error ellipse swallows the jump, discouraging scrutiny and making the track look merely "noisy" rather than impossible. The effect is a COP that misroutes interception, mis-attributes a unit's location, or seeds distrust in genuine PLI once operators notice the physics don't hold.

## Preconditions / Required access
- Valid enrolled client cert and an open CoT stream to the server (P1, TCP/TLS 8089). No special role, mission ownership, or admin rights.
- Ability to author CoT events with attacker-chosen `uid`, `point`, and `detail/track` — i.e. any client that can emit CoT (native ATAK/iTAK, or a `pytak`/`takproto`/`node-CoT` script). The cert authenticates the *connection*, not the asserted `uid`/`callsign`/position.
- For impersonation of an existing track, knowledge of the victim's `uid` so that last-write-wins overwrites it (see TAK-IMP-001). For a wholly fabricated track, no prior knowledge is needed.

## Attack
Abuses the trust assumption that a track's geospatial position is physically self-consistent over time. CoT carries no integrity binding between consecutive points of the same `uid`: each `<event uid=...>` is independent, and the server forwards the latest by timestamp (last-write-wins) without any kinematic sanity check. Two variants:

1. **Position teleportation.** Emit successive events for one `uid` whose `point/@lat`,`@lon` deltas over `dt = time_n - time_{n-1}` imply a great-circle speed far above the per-type ceiling (e.g. a ground atom `a-f-G` crossing tens of km in seconds). The render jumps; downstream consumers (geofence logic, routing, "snap to nearest unit") act on the bogus position.
2. **Declared-vs-derived inconsistency.** Keep position motion plausible but make `detail/track/@speed` and `@course` disagree with the position-derived velocity — e.g. `track` reports `speed="0"` (stationary) while the position walks across the map, or a `course` pointing opposite the direction of travel. Consumers that trust the declared track (heading arrows, lead-prediction, ETA) are deceived even when the dots look fine.

Both variants are amplified by **error inflation**: set `point/@ce` and `@le` to large values (e.g. `ce="9999"`) so the COP draws a huge uncertainty ring. A teleport "within" a 9999 m ring reads as GPS noise; an analyst eyeballing the screen sees a fuzzy blob, not an impossible leap. Setting `how="m-g"` (machine/GPS) further dresses the fabricated point as sensor-derived rather than human-entered.

### Illustrative artifact (lab-only, fabricated)
Two consecutive events for the same fake `uid`, 4 seconds apart, implying ~hundreds of km in 4 s for a *ground* atom — kinematically impossible — with `ce` inflated and a contradictory all-zero `track`:

```xml
<!-- t = T0 -->
<event version="2.0" uid="GHOST-1138" type="a-f-G-U-C"
       time="2026-06-20T12:00:00Z" start="2026-06-20T12:00:00Z"
       stale="2026-06-20T12:05:00Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="100.0" ce="9999.0" le="9999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <__group name="Cyan" role="Team Member"/>
    <track course="0.0" speed="0.0"/>
  </detail>
</event>

<!-- t = T0 + 4s : same uid, ~3.3 deg lat jump => impossible ground speed -->
<event version="2.0" uid="GHOST-1138" type="a-f-G-U-C"
       time="2026-06-20T12:00:04Z" start="2026-06-20T12:00:04Z"
       stale="2026-06-20T12:05:04Z" how="m-g">
  <point lat="15.6789" lon="-98.7654" hae="100.0" ce="9999.0" le="9999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <__group name="Cyan" role="Team Member"/>
    <track course="0.0" speed="0.0"/>
  </detail>
</event>
```

Here ~3.33° of latitude ≈ 370 km in 4 s ⇒ ~92,000 m/s, and yet `track/@speed="0.0"` — both the teleport and the declared/derived contradiction are present in one pair.

## Observable artifacts
Concrete signals a defender can collect, independent of whether the render "looked off":

- **On the wire (8089 / mesh 239.2.3.1:6969):** a sequence of CoT events sharing one `uid` whose position deltas imply speeds above any plausible ceiling for the declared `type` dimension (`G`/`A`/`S`/`U`). Often paired with anomalously large `ce`/`le`, and frequently a static or contradictory `<track>` element.
- **Server telemetry:** in `takserver-messaging.log` and the relational CoT store (OpenTAKServer `cot`/`points` tables), consecutive rows for one `uid` with large `(distance, 1/dt)` products. The CoT store is the ideal vantage because it has ordered, timestamped history per `uid` — the exact substrate for a kinematic monitor.
- **Cross-source contradiction:** declared `track/@speed`,`@course` versus the velocity derived from consecutive `point`s; and `ce` magnitude versus jump magnitude (a jump ≫ `ce` is not "noise within error," it is motion). A genuinely stationary unit (`track speed=0`) whose position nonetheless walks is internally inconsistent.
- **Provenance mismatch:** `how="m-g"` (claims GPS) on points that are too clean / grid-snapped / periodic (T3 (Injection-cleanliness / GNSS-jitter) - see ../../docs/DETECTION-THEMES.md (open research)) or that teleport — real GPS neither teleports nor reports zero jitter.
- **Cert binding:** the offending `uid`/`callsign` may fall outside the set historically owned by the presenting cert CN (cert↔callsign/UID binding theme), giving a second, orthogonal flag.

## Detection (conceptual)
Primary logic is **kinematic/physics-plausibility per `uid`** (detection theme T2): maintain per-`uid` last-known `(lat, lon, time)`; on each new event compute great-circle distance and `dt`, derive speed, and compare to a per-`type`-dimension ceiling. Cross-check the **declared** `track` against the **position-derived** velocity (T5, type/affiliation anomalies, and T8, replay/stale-time, for the `dt` edge cases). Crucially, do **not** let large `ce`/`le` excuse the jump: a displacement that exceeds the combined error budget by orders of magnitude is real motion, not uncertainty — so test `distance` against `ce`, and flag `distance >> ce`.

```
ceiling = { G: 30, A: 350, S: 35, U: 15 }   # m/s, generous per-type ceilings (lab values)

on_event(e):
    u = e.uid
    p = (e.point.lat, e.point.lon)
    t = e.time
    prev = state.get(u)

    # declared-vs-derived check (independent of history beyond one step)
    if prev:
        dt = t - prev.t
        if dt <= 0:                      # duplicate / out-of-order => T8, handle separately
            flag(u, "nonmonotonic_time"); 
        else:
            dist = great_circle(prev.p, p)          # meters
            v_derived = dist / dt                   # m/s
            dim = type_dimension(e.type)            # G/A/S/U/P
            cap = ceiling.get(dim, 30)

            if v_derived > KINEMATIC_FACTOR * cap:   # teleport
                flag(u, "impossible_speed", v=v_derived, cap=cap)

            if dist > CE_FACTOR * max(e.point.ce, prev.point.ce):  # jump >> error ring
                flag(u, "jump_exceeds_error", dist=dist, ce=e.point.ce)

            v_declared = e.detail.track.speed if e.detail.track else None
            if v_declared is not None:
                if v_declared == 0 and v_derived > STATIONARY_EPS:
                    flag(u, "moving_but_track_zero")
                elif rel_error(v_declared, v_derived) > SPEED_TOL:
                    flag(u, "declared_vs_derived_speed")
                course_derived = bearing(prev.p, p)
                if e.detail.track.course is not None and \
                   angdiff(e.detail.track.course, course_derived) > COURSE_TOL and \
                   v_derived > STATIONARY_EPS:
                    flag(u, "declared_vs_derived_course")

    state[u] = {p, t, point: e.point}
```

Tune `KINEMATIC_FACTOR`, `CE_FACTOR`, `SPEED_TOL`, `COURSE_TOL` per deployment; maintain ceilings per `type` prefix (a `b-*` bit or `u-d-*` drawing has no kinematics and should be exempted). Severity rises when multiple flags co-fire (e.g. `impossible_speed` + `jump_exceeds_error` + `moving_but_track_zero`) or when the cert↔UID binding (T1) is also violated.

**Confounders / false positives:** legitimate fast platforms (genuine air tracks, manned aircraft relays) approach the air ceiling; GPS multipath/cold-fix can briefly produce a large jump with *honestly* large `ce` (which is why `jump_exceeds_error` is the discriminator, not jump alone); network buffering/reordering yields out-of-order timestamps that inflate apparent speed when `dt` is mis-derived (mitigate by ordering on `time`, not arrival); manual placement / cursor drops legitimately set `track speed=0` with a moving icon if an operator re-drops a marker; mode transitions (a unit that genuinely boards a vehicle) change the applicable ceiling. Use per-`type` ceilings and require sustained or multi-flag violations before alerting hard.

## Mitigations / hardening
- Run a **server-side kinematic validator** on the CoT ingest path (or as a SIEM detection over the CoT store) so teleporting tracks are flagged/quarantined before fan-out; `cotlib`-style validation can reject malformed events but does not, by itself, enforce kinematics — add the per-`uid` speed/track check.
- **Bind `uid`/`callsign` to cert CN** (T1): refuse or quarantine events whose asserted `uid` is outside the set historically owned by the presenting cert, removing the impersonation path that makes hostile teleportation of *someone else's* track possible.
- **Do not let `ce`/`le` suppress alerts** in the UI or detection logic — render large-error tracks distinctly and still subject them to the jump-vs-error test.
- Prefer/annotate `how` provenance: treat `m-g` claims as a hypothesis to be checked against jitter/cleanliness (T3 (Injection-cleanliness / GNSS-jitter) - see ../../docs/DETECTION-THEMES.md (open research)), not as ground truth.
- Cap or sanity-bound `ce`/`le` on ingest so a single client cannot assert a 9999 m ring to cloak motion.

## Notes & open questions
- Relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID impersonation / last-write-wins overwrite — the vehicle for hijacking an existing track), T3 (Injection-cleanliness / GNSS-jitter) - see ../../docs/DETECTION-THEMES.md (open research) — distinguishes scripted from genuine PLI and complements the kinematic test, and the replay/stale-time techniques in the **TAK-IMP** series (non-monotonic `time`, force-removal via `stale<=time`).
- Open problem: principled, per-platform speed/acceleration ceilings for the civilian TAK ecosystem are unpublished; ADS-B/AIS spoof-detection work ([Strohmeier et al.](https://arxiv.org/abs/1307.3664), [arXiv 1904.09969](https://arxiv.org/pdf/1904.09969)) offers transferable kinematic-plausibility and ML models, but CoT-specific thresholds remain a tuning exercise.
- The smooth, declared-consistent variant (no teleport, fabricated path with self-consistent `track`) is much harder to catch on physics alone and pushes detection toward cross-source corroboration (independent sensor, federation provenance) and injection-cleanliness statistics.
