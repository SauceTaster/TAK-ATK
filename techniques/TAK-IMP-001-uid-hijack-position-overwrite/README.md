---
id: TAK-IMP-001
title: UID Hijack Position Overwrite
tactic: Deception / Impact
status: poc
coverage: both
position: P1
components:
  - CoT stream (TCP/TLS 8089)
  - CoT event uid / point
  - Last-write-wins event store
  - TAK Server SSL listener
  - All subscribed EUDs (COP)
civ_tooling: true
tooling:
  - pytak
  - takproto
  - node-CoT
  - any mTLS CoT client
detectability: medium
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[ADS-B/AIS/GNSS spoof-detection ML (arXiv 1904.09969)](https://arxiv.org/pdf/1904.09969)"
---

# TAK-IMP-001 — UID Hijack Position Overwrite

## Summary
A victim end-user device (EUD) suddenly teleports across the map — or freezes in
place — for **every** operator watching the Common Operating Picture, while the
victim's own device shows it sitting exactly where it really is. The adversary
achieves this without touching the victim: they emit a schema-valid CoT event
whose `uid` equals the victim's `uid` but with an attacker-chosen `point`. Because
the server's position-information store is **last-write-wins by `uid`**, the
forged event overwrites the genuine one for all subscribers. The COP now shows a
lie about where a friendly unit is, and force-laydown, routing, and fires
decisions downstream of that icon are poisoned.

## Preconditions / Required access
- **Valid enrolled client certificate (P1).** The adversary holds any legitimate
  EUD cert that can open the mutual-TLS CoT stream on `8089` and is permitted to
  publish into the same group/channel the victim publishes to. No special role,
  no mission ownership, no admin. This is the default authenticated-insider
  position — a lost/stolen device, a malicious team member, or a re-used
  enrollment package.
- **Knowledge of the target `uid`.** The victim's `uid` is not secret: it is
  broadcast in every PLI the victim sends and is readable from the CoT stream
  (any subscriber sees it) or harvested via Marti enumeration
  ([TAK-DIS-001](../TAK-DIS-001-unauth-marti-enumeration/README.md)). Callsign is
  optional but lets the attacker make the forged event look fully genuine.
- The mesh/multicast variant (UDP `239.2.3.1:6969`) drops the cert requirement
  entirely (P0 on the local segment), since mesh SA is unauthenticated; the
  server-routed variant described here is the P1 case that reaches the whole COP.

## Attack
The trust assumption abused is the core of the CoT data model: **`uid` +
`callsign` + `point` are sender-asserted and are NOT bound to the client
certificate.** The X.509 cert authenticates the *connection*; it does not
authorize *which identities* a connection may speak for. The server accepts any
well-formed event from any authenticated stream and files it by `uid`. When a new
event arrives with a `uid` that already exists, the latest event **by timestamp**
overwrites the prior one in the position store and is fanned out to all
subscribers — classic last-write-wins.

So the adversary, from their own legitimate cert session, simply publishes an
event reusing the victim's `uid`:

- Set `uid` = victim's UID (e.g. `GHOST-1138`).
- Set `point/@lat,@lon` to the attacker-chosen location — anywhere on earth for a
  **teleport**, or repeat the victim's last known point to **freeze** the icon and
  mask real movement.
- Set `time`/`start` to "now" (or slightly in the future) so the forged event wins
  the last-write-wins race against the victim's real PLI.
- Optionally copy `callsign`, `__group`, `takv`, and a plausible `track` so the
  event is indistinguishable from a genuine update at the schema/detail level.
- Re-send on a cadence faster than the victim's PLI interval to keep ownership of
  the icon (a sustained overwrite); a single shot causes a momentary jump that the
  victim's next real PLI corrects.

Variants of the same primitive: setting `point` to `0.0/0.0` parks the unit in the
Gulf of Guinea ("null island"), repeating a stale point freezes it, and walking
the point smoothly fabricates a false track. The forged `type` can also be flipped
(see [TAK-IMP-003](../TAK-IMP-003-affiliation-flip/) affiliation flip) but the
minimal, highest-impact version changes only position. Because the event is schema-valid and arrives over a trusted mTLS
session, neither the server nor the receiving EUDs reject it.

### Illustrative artifact (lab-only, fabricated)
```xml
<!-- Sent from the ATTACKER's own valid cert session on 8089, reusing the
     VICTIM's uid GHOST-1138. All values fabricated/lab-only. -->
<event version="2.0"
       uid="GHOST-1138"
       type="a-f-G-U-C"
       how="m-g"
       time="2026-06-20T14:05:00.000Z"
       start="2026-06-20T14:05:00.000Z"
       stale="2026-06-20T14:06:15.000Z">
  <point lat="12.3456" lon="-98.7654" hae="135.0" ce="3.2" le="6.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <__group name="LAB-CELL-1" role="Team Member"/>
    <takv device="ANDROID-deadbeef" platform="ATAK-CIV" version="5.x"/>
    <track course="0.0" speed="0.0"/>
    <precisionlocation geopointsrc="GPS" altsrc="GPS"/>
  </detail>
</event>
```
The victim's *real* device keeps sending the same `uid=GHOST-1138` from its true
location; whichever event has the newer `time` wins the COP. Re-emitting the
forgery every few seconds keeps the false `12.3456 / -98.7654` on the map.

## Observable artifacts
This is the rare deception that is *invisible on the map but loud on the wire* —
the COP shows one consistent (false) icon, but the server saw two senders fight
over one `uid`. Concrete signals:

- **Cert/identity split on a single `uid` (flagship signal).** The TAK Server SSL
  listener logs each connection's cert DN/serial/CN and source IP. Persisted CoT
  (e.g. OpenTAKServer `cot`/`euds` tables, or `takserver-messaging.log`) can be
  joined to that session. The forged event for `GHOST-1138` arrives bound to the
  **attacker's** cert CN/serial, while the genuine history of that `uid` is bound
  to the **victim's** cert. One `uid`, two certs.
- **Two concurrent sessions asserting the same `uid`.** During a sustained
  overwrite the victim and attacker are both connected and both publishing
  `GHOST-1138` — two live SSL sessions (two source IPs / two CNs) claiming one
  identity at the same time.
- **Per-`uid` teleport.** Consecutive accepted events for `GHOST-1138` jump a
  great-circle distance over a `dt` that implies an impossible ground speed
  (kinematic implausibility), then snap back when the victim's PLI wins — a
  flip-flop / oscillation between two positions.
- **Timestamp / `stale` oddities.** The forged event may carry a `time` slightly
  in the future (to win the race) or a `stale` window that differs from the
  victim's habitual interval; rapid alternation produces out-of-order or
  duplicate-`uid` bursts.
- **Injection cleanliness.** Forged points are often too clean — grid-snapped,
  `0.0/0.0`, or lacking the GPS jitter and `ce`/`le` variance of a real GNSS fix —
  whereas the victim's genuine PLI jitters naturally.
- **Transport fingerprint.** The attacker's client may be `pytak`/`takproto`/
  `node-CoT` rather than ATAK/iTAK/WinTAK, distinguishable by JA3 on `8089` and by
  protobuf framing (`0xbf`) or detail-ordering quirks.

## Detection (conceptual)
Detection theme: this is the canonical case for **T1 (cert<->callsign/UID/group
binding)** — join every CoT event to its TLS cert session and alert when a `uid`
is asserted from a cert outside the set historically/enrolled for that `uid`
(CN==callsign by convention, so a CN/UID mismatch is the tell). Reinforce with
**T2 (kinematic/physics plausibility)** (per-`uid` teleport beyond platform max
speed), **T8 (replay/stale-time anomalies)** (future-dated/out-of-order events,
`uid` refreshing from a different session), and **T3 (injection cleanliness)**
(too-clean/grid-snapped points) as corroborators. The strongest, lowest-FP signal
is **two distinct certs (or two concurrent sessions) writing one `uid`**.

```text
# pseudocode — joins SSL-listener sessions to persisted cotEvent rows
# builds/uses a learned binding: uid -> owning cert (CN/serial), seeded at enrollment

for each accepted cot_event E:
    sess  = ssl_session_for(E.connection)         # cert CN, serial, src_ip, t
    owner = uid_cert_binding.get(E.uid)           # historical/enrolled owner of this uid

    # T1 cert<->uid binding violation — the flagship trigger
    if owner is not None and sess.cert_serial != owner.cert_serial:
        raise alert("uid-hijack-cert-mismatch",
                    uid=E.uid, seen_cn=sess.cert_cn, owner_cn=owner.cert_cn,
                    src_ip=sess.src_ip)

    # convention check: CN should equal asserted callsign for self-owned PLI
    if E.callsign and sess.cert_cn and E.callsign != sess.cert_cn \
       and E.uid not in sess.delegated_uids:
        raise alert("uid-callsign-cn-divergence", uid=E.uid)

    # T1b two live sessions claiming one uid right now
    if active_sessions_asserting(E.uid, window=30s) >= 2:
        raise alert("uid-concurrent-assertion", uid=E.uid)

    # T2 per-uid teleport / kinematic implausibility
    prev = last_point(E.uid)
    if prev:
        v = great_circle(prev.point, E.point) / max(E.time - prev.time, 1s)
        if v > MAX_SPEED[platform_class(E.type)]:
            raise alert("uid-teleport", uid=E.uid, implied_speed=v)

    # T8 replay/stale-time corroborators
    if E.time > now() + skew_tolerance or E.time <= prev.time:
        flag("uid-time-anomaly", uid=E.uid)

    # T3 injection cleanliness corroborator (advisory; see Notes)
    if grid_snapped(E.point) or E.point == (0.0, 0.0) or low_jitter(E.uid):
        flag("uid-point-too-clean", uid=E.uid)

    update_uid_position_history(E)
```

**Confounders / false positives:** legitimate device re-enrollment or
re-provisioning gives an EUD a **new cert with the same `uid`** (cert-serial
changes without an attack) — re-key the binding on an authenticated enrollment
event, don't alarm. Some workflows legitimately let one cert speak for several
UIDs (a gateway, a sensor bridge, a server-side plugin re-emitting tracks) — these
need an explicit `delegated_uids` allow-list. GPS multipath, a genuinely fast
platform (air `a-f-A`), or a long PLI gap can produce a real large jump that is
not a teleport; tune `MAX_SPEED` per platform class and require corroboration
(cert mismatch *and* teleport) before high-severity paging. Concurrent-assertion
can also be a brief overlap during a device handoff. Inject-cleanliness for CoT is
an **open problem** (see Notes) — treat it as advisory only.

## Mitigations / hardening
- **Bind identity to the cert at the server.** Enforce (or, where the product
  lacks it, add via plugin/proxy) a rule that a connection may only publish events
  whose `uid`/`callsign`/`__group` fall within the set enrolled for that cert CN.
  This is the single highest-value control and turns the flagship detection into
  prevention.
- **Per-`uid` ownership / first-writer pinning.** Reject or quarantine events that
  assert a `uid` already owned by a different active cert session rather than
  blindly applying last-write-wins.
- **Server-side kinematic gate.** Drop or hold events that imply impossible
  per-`uid` speed; this neutralizes teleports even when cert binding is absent.
- **Cert hygiene.** Issue one cert per device with `uid`/callsign baked into the
  CN, scope group membership tightly, and revoke promptly on loss/compromise so a
  stolen package cannot publish into the victim's channel.
- **Ship telemetry to a SIEM.** `takserver-messaging.log` + SSL-listener cert logs
  + persisted CoT, joined on session, so the cert<->`uid` mismatch is queryable.
- **Operator UX:** surface a "position disputed" or "identity conflict" indicator
  when the server sees competing writers for one `uid`, so operators don't trust a
  silently overwritten icon.

## Notes & open questions
- This is a **building-block Impact primitive**: the same last-write-wins +
  unbound-`uid` mechanism underlies force-delete (`t-x-d-d`), affiliation/type
  flips, and impersonation. It directly consumes discovery output from
  [TAK-DIS-001](../TAK-DIS-001-unauth-marti-enumeration/README.md) (which hands
  the attacker the victim `uid`/callsign/group) and overlaps the passive read of
  [TAK-COL-001](../TAK-COL-001-passive-cop-subscription/README.md). The mesh/
  multicast (P0) variant relates to
  [TAK-COL-004](../TAK-COL-004-mesh-multicast-collection/README.md).
- **Open problem — injection cleanliness for CoT.** Whether forged points can be
  reliably separated from genuine PLI by GNSS-jitter / grid-snap / periodicity
  signatures (KS or variance tests, as done for ADS-B/AIS spoof detection) is
  unstudied for CoT and is left as a research task; the artifact above is a
  candidate corpus seed.
- **Open question — binding bootstrap.** The cert<->`uid` binding has to be
  learned or provisioned. Can it be derived safely at enrollment (cert-signing
  `8446` events) without a manual roster, and how should it survive legitimate
  re-key without opening a window for hijack? Relates to the federation-provenance
  theme (T6) when the victim `uid` originates from a remote federate.
