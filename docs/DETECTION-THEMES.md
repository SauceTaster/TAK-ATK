# Detection Themes — cross-cutting strategies

Per-technique pages each carry their own detection notes. This page collects the
**reusable detection strategies** those pages draw on, so you can build the
shared machinery once and apply it across many techniques. Detection here is
expressed as **conceptual logic + pseudocode** (this repo does not ship turnkey
Sigma/Zeek/Suricata rule packs — porting the logic to your SIEM is the reader's
step, and a deliberate one). See [`TELEMETRY.md`](TELEMETRY.md) for the data
each strategy consumes.

Most TAK misuse is **protocol-valid** — the malicious event is well-formed and
from an authenticated peer. So the signal is almost never "malformed content."
It is **the mismatch between what the payload asserts and what the transport,
physics, history, or independent ground truth say.** Every theme below is a way
of measuring one of those mismatches.

---

## T1 — Cert ↔ callsign/UID/group binding (the flagship)

**Idea.** The protocol never binds the asserted identity to the certificate that
carried it ([`COT-PRIMER.md`](COT-PRIMER.md)). So *you* do. Tap CoT where the TLS
session is still attributable (server tap / broker), and join every event to its
client-cert session. Alert when an event's `uid` / `contact.callsign` / `__group`
falls outside the set historically owned by that cert CN. By deployment
convention CN == callsign, so a disagreement is high-fidelity.

```text
on each CoT event E with session cert C:
    owned = identity_baseline[C.cn]          # uids/callsigns/groups seen for this cert
    if E.uid not in owned.uids and E.uid in global_known_uids:
        alert("uid asserted by foreign cert", E.uid, C.cn)      # impersonation / hijack
    if E.callsign != C.cn and E.callsign in global_known_callsigns:
        alert("callsign/cert mismatch", E.callsign, C.cn)
    if same_uid_seen_on_two_live_sessions(E.uid):
        alert("uid collision across certs", E.uid)              # two devices, one identity
    update identity_baseline[C.cn] with E
```

**Covers:** TAK-DEC-001, TAK-DEC-002, TAK-IMP-001, TAK-IMP-003, and is a
prerequisite signal for most Impact techniques.
**Confounders:** legitimate device re-provisioning, shared/role certs, callsign
changes. Maintain a baseline with aging, and treat first-seen as informational.

## T2 — Kinematic / physics plausibility per UID

**Idea.** Borrow the mature ADS-B/AIS/GNSS detector families. Between consecutive
points for a `uid`, compute great-circle distance ÷ Δt and gate against a
per-`type` max speed; cross-check any declared `track` speed/course against the
position-derived values; flag impossible acceleration and altitude jumps.

```text
on each CoT event E (uid u, point p, time t):
    prev = last_point[u]
    if prev:
        v = great_circle(prev.p, p) / (t - prev.t)
        if v > max_speed(E.dimension):        # dismount/vehicle/air/sea ceiling
            alert("implausible speed", u, v)
        if E.track and abs(E.track.speed - v) > tol and jump >> p.ce:
            alert("declared track inconsistent with motion", u)
    last_point[u] = (p, t)
```

For low-and-slow drift that evades hard thresholds, layer an unsupervised model
(LSTM autoencoder / trajectory-segmented Isolation Forest) and innovation/chi-square
residual tests against an independent estimate (dead-reckoning or a 2nd sensor).
**Covers:** TAK-IMP-001, TAK-IMP-002, TAK-IMP-004, TAK-RPL-001.
**Confounders:** GPS jitter, genuine fast movers, aircraft, reconnects, coordinate
rounding. Gate on `ce/le` and require sustained violation.

## T3 — Injection-cleanliness / GNSS-jitter signature  *(open research)*

**Idea.** Real device PLI carries characteristic GNSS measurement jitter and
multipath noise; scripted injection tends to be unrealistically smooth,
grid-snapped, or perfectly periodic in time. A KS/variance test on per-`uid`
position residuals and update-interval periodicity can separate synthetic from
genuine tracks.

This is **well established for AIS but unstudied for CoT** — it is one of the
repo's flagged novel gaps ([`PRIOR-ART.md`](PRIOR-ART.md)). Treat as a research
direction: a labeled benign-vs-injected CoT corpus (generate it in [`/lab`](../lab/))
is the missing ingredient.
**Covers (aspirationally):** TAK-IMP-002, TAK-IMP-004, TAK-RPL-001.

## T4 — Rate / volume anomalies

**Idea.** Baseline per-cert event rate, unique-`uid` creation rate, spatial
spread, and message cadence (a human in ATAK vs a script have very different
shapes). Alert on bursts and on **read/write asymmetry** — a session that drains
the COP but emits little/no self-PLI is not behaving like a real EUD.

```text
per cert C over window W:
    if events_per_sec(C) > k * baseline(C):            alert("rate spike", C)
    if new_uids(C, W) > k * baseline_newuid(C):        alert("uid burst", C)
    if bytes_in(C)/bytes_out(C) > r and self_pli(C)==0: alert("silent listener", C)
```

**Covers:** TAK-COL-001, TAK-IMP-002, TAK-IMP-006, TAK-IMP-008, TAK-DEC-002.
**Confounders:** sensor-bridge feeds (adsbcot/aiscot) legitimately emit many
uids — allowlist known bridge certs.

## T5 — CoT type / affiliation / emergency anomalies

**Idea.** Enumerate semantically dangerous type codes and watch **transitions and
source mismatches**, not malformed content. Affiliation-char flips (`a-f`↔`a-h`)
on a stable `uid`; hostile atoms originating from internal/enrolled certs; all
`b-a-*` emergency events; `t-x-d-d` deletes; `r-*`/geofence lifecycle changes;
`how=h-*` (human-entered) provenance from a role that should be machine-sourced.

```text
on each CoT event E (uid u):
    if affiliation(E.type) != affiliation(last_type[u]):  alert("affiliation flip", u)
    if E.type starts "b-a-":      raise_high_signal(E)     # emergency — always review
    if E.type == "t-x-d-d":       check_delete_ownership(E.link.uid, E.cert)  # see T-deletes
    last_type[u] = E.type
```

**Covers:** TAK-IMP-003, TAK-IMP-005, TAK-IMP-006, TAK-IMP-007.
**Confounders:** legitimate re-classification of a contact; rehearsed drills.

## T6 — Federation provenance & cross-domain attribution

**Idea.** Federation strips originating EUD identity and trusts at CA/federate
granularity, so a forged event injected on one server spreads cross-domain with
collapsed attribution. **Synthesize the provenance the protocol drops:** tag and
log, per CoT, the inbound federate channel and the remote→local group mapping it
arrived through. Then alert on new/enabled `federation-outgoing`, new
`fed-truststore.jks` CA aliases, CoT inconsistent with a federate's allowed
outbound groups, and federated CoT appearing in groups with no prior federated
source.
**Covers:** TAK-CMD-001, TAK-CMD-002, TAK-CMD-003.
**Confounders:** legitimate new partner onboarding — gate on a change-control
allowlist.

## T7 — Mission / config / package change detection

**Idea.** Several persistence/evasion techniques are *only* visible as
file/config changes. Put `CoreConfig.xml`, `fed-truststore.jks`, federation
policy, the plugins dir, certs, and the issued-cert inventory under FIM with diff
alerting. Inspect data-package manifests for `onReceiveImport`/`onReceiveDelete=true`,
dangerous `contentTypes` (`.pref`/APK/cert/map-source), `uid` collisions, and
map-source/video URLs to non-allowlisted hosts. **Treat the audit logger being
turned off as an attack signal.**
**Covers:** TAK-EVA-003, TAK-PER-001, TAK-PER-002, TAK-PER-005, TAK-PER-006,
TAK-IMP-009.

## T8 — Replay / stale-time anomalies

**Idea.** Validate the `time/start/stale` triple. Flag `stale − time` far
exceeding the per-type norm (persistence abuse), `stale` set far in the future,
`stale ≤ time` (force-removal), duplicate/out-of-order generation timestamps
(replay), the `<image>`-detail stale bypass, and `uid`s that keep refreshing
**after their owning cert's TLS session has closed**.

```text
on each CoT event E (uid u, cert C):
    if E.stale <= E.time:                    alert("force-stale / removal", u)
    if (E.stale - E.time) > norm(E.type)*k:  alert("over-long validity (ghost pin)", u)
    if seen[(u, E.time)]:                    alert("replay (duplicate generation ts)", u)
    if u refreshing and not session_open(owner_cert[u]):  alert("uid alive after cert gone", u)
    seen.add((u, E.time))
```

**Covers:** TAK-RPL-001, TAK-IMP-005, TAK-IMP-002.
**Confounders:** clock skew between EUDs — normalize and allow a tolerance.

## T9 — Network / transport fingerprinting on encrypted streams

**Idea.** On mTLS 8089 the payload is opaque, so fingerprint the **client** with
JA3/JA3S to separate genuine ATAK/WinTAK/iTAK TLS stacks from `pytak`/`takproto`/
`goatak` injectors, and inspect the presented client-cert CN/issuer against the
local CA. On cleartext/mesh, byte-signature the `0xbf` framing and the
`239.2.3.1:6969` multicast, and alert on **any** use of plaintext CoT/HTTP-Marti
ports.
**Covers:** TAK-EVA-001, TAK-COL-003, TAK-COL-004, TAK-CMD-001.
**Confounders:** legitimate non-ATAK integrations (a server-side bridge) — these
should be inventoried and allowlisted by cert, not by JA3 alone.

---

## Putting it together — a layered model

| Layer | Themes | Catches |
|---|---|---|
| **Identity** | T1, T9 | impersonation, hijack, rogue clients/servers |
| **Physics** | T2, T3 | teleporting / fabricated / replayed tracks |
| **Behavior** | T4, T5, T8 | floods, emergencies, deletes, affiliation flips, ghosts |
| **Provenance** | T6, T7 | cross-domain injection, persistence, config tamper |

No single layer is sufficient — a careful adversary defeats any one in
isolation. The defensible posture is **identity-bound CoT + physics + behavior +
provenance**, with the audit/telemetry plumbing from [`TELEMETRY.md`](TELEMETRY.md)
underneath.
