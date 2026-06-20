---
id: TAK-COL-001
title: Passive COP Subscription
tactic: Collection / Exfiltration
status: theoretical
coverage: attack-only
position: P1
components: [TAK Server, ATAK-CIV, iTAK, WinTAK-CIV, OpenTAKServer, FreeTAKServer, taky, pytak, takproto, node-CoT]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, openssl, socat]
detectability: low
references:
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
---

# TAK-COL-001 — Passive COP Subscription

## Summary
An adversary who already holds a valid enrolled client certificate opens a single legitimate stream connection and simply *listens*. Because the TAK Server fans out broadcast situational-awareness (SA) traffic to every subscribed connection by default, that one session receives the entire Common Operating Picture — every unit's position (PLI), GeoChat, remarks, status, and track — and pipes it into an off-the-shelf parser (takproto / node-CoT / pytak). The COP itself is unchanged and looks healthy to every operator; the harm is total loss of confidentiality of force disposition, movement patterns, and command chatter, with no visible artifact on anyone's map. Because there is no injection and no malformed traffic, the activity is nearly indistinguishable from a normal client at the protocol layer.

## Preconditions / Required access
- **Valid enrolled client cert (P1).** Any certificate that passes mutual-TLS enrollment to the CoT stream port (TCP/TLS **8089**) is sufficient. No special role, mission ownership, or admin rights are required — the entitlement to *receive* broadcast SA is implicit in being a connected EUD.
- No write capability is needed. The adversary never has to send a well-formed self-marker, join a mission, or pass any authorization beyond the TLS handshake.
- Group/data-feed scoping (`__group`, mission subscriptions) narrows but rarely eliminates what a generic connection sees: the default `__ANON__`/base broadcast channel on most civilian deployments carries the bulk of SA. A cert whose CN is mapped to a broad group sees correspondingly more.
- Equivalent passive collection is also possible **off-cert** at P0 on the cleartext mesh path (UDP multicast `239.2.3.1:6969`, no auth) — see Notes — but this page covers the *authenticated-client* server-fanout variant.

## Attack
The trust assumption abused is **subscription symmetry**: TAK Server treats a connection that has completed mutual-TLS as a peer entitled to the broadcast firehose, and it does not require that a connection *contribute* SA in order to *consume* it. There is no protocol-level notion of "this cert is read-only" or "this cert must self-report to stay subscribed." A genuine EUD both emits its own PLI and drinks the COP; the adversary keeps only the second half of that contract.

Mechanically:
1. Establish a TLS stream to `:8089` presenting the enrolled client cert. Authentication binds the *connection*, not any asserted identity, and grants subscription.
2. Read the stream. On a v1-protocol stream each `TakMessage` is framed `0xbf <varint len>`; legacy deployments emit CoT XML `<event>` documents back to back. Either is trivially decoded by `takproto`/`node-CoT`/`pytak`.
3. Parse and persist. Every inbound `<event>` yields `uid`, `type` (atom affiliation/dimension), `point` (lat/lon/hae), and `detail` children — `contact/@callsign`, `__group/@name`, `track/@course,@speed`, `status/@battery`, `remarks`, `__chat`. Aggregated over time this reconstructs full order-of-battle, movement vectors, and the social graph of who talks to whom.
4. Optionally **exfiltrate**: forward the decoded stream (or raw CoT) to an attacker-controlled sink outside the deployment.

The adversary may *never transmit a single CoT event after the handshake*. That is the entire point: the collection is a side effect of a normal subscription.

### Illustrative artifact (lab-only, fabricated)
A passive subscriber connects and the server pushes broadcast SA to it. Representative inbound events the listener would decode (fabricated values):

```xml
<!-- Inbound PLI the passive subscriber receives (does NOT send) -->
<event version="2.0" uid="ANDROID-deadbeef" type="a-f-G-U-C"
       time="2026-06-20T12:00:00Z" start="2026-06-20T12:00:00Z"
       stale="2026-06-20T12:01:15Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="210.0" ce="9.0" le="9.0"/>
  <detail>
    <contact callsign="LAB-ALPHA" endpoint="*:-1:stcp"/>
    <__group name="Cyan" role="Team Member"/>
    <track course="271.4" speed="3.1"/>
    <status battery="74"/>
    <takv device="LAB-PHONE" platform="ATAK-CIV" version="5.x"/>
  </detail>
</event>
```

```text
# Conceptual session shape (NOT runnable) — connect, drain, never write:
TLS 8089  <client cert CN=GHOST-1138>
  -> [TLS ClientHello / cert / Finished]      (only bytes the attacker sends)
  <- 0xbf <len> TakMessage(uid=ANDROID-deadbeef ...)
  <- 0xbf <len> TakMessage(uid=ANDROID-cafef00d ...)
  <- 0xbf <len> TakMessage GeoChat b-t-f "..."
  ...                                          (sustained inbound, ~0 outbound)
```

## Observable artifacts
Even though the attack emits almost nothing, it is not perfectly silent. Candidate signals, by source:

- **Read/write asymmetry per cert/session (strongest).** A genuine EUD subscribes *and* periodically emits its own PLI (self-marker, `how=m-g`, `takv` matching a real platform) every few seconds. A pure listener consumes large volumes but produces little or no self-marker traffic. The ratio `inbound_events / outbound_events` (or outbound bytes) for the session is wildly skewed versus the fleet baseline.
- **No self-UID presence.** The cert's session never contributes an `<event>` whose `uid` it then refreshes — i.e. the CN owns no marker on the COP, yet the connection persists. Normal EUDs "appear on the map"; this one does not.
- **Connect–drain–disconnect cadence.** Short-lived sessions that connect, pull a burst of SA, and drop — or long-lived sessions with zero write activity — both deviate from the steady connect-and-self-report pattern of real clients. Visible in `takserver-messaging.log` connection lifecycle events and broker (RabbitMQ) per-subscriber metrics.
- **Transport / client fingerprint.** JA3 of `pytak`/`takproto`/custom OpenSSL/`socat` clients differs from the genuine ATAK-CIV/iTAK/WinTAK-CIV TLS stack and from the platform asserted (if any) in `takv`. A connection presenting JA3 of a scripting client but no `takv` at all is doubly anomalous.
- **CoT-shaped egress to non-TAK destinations.** If the listener re-emits collected data, a network sensor may see CoT XML or `0xbf`-framed protobuf, or bulk decoded SA, flowing to an address that is not a known TAK peer/federate — the clearest exfil tell, though it lives outside the TAK server's own telemetry.
- **Read-side audit gap.** Reads frequently are not audited the way writes are; `marti_data_access_audit_log` covers Marti REST data access, not stream-broadcast fanout — so the very absence of a write trail for an otherwise busy session is itself a (weak) signal.

## Detection (conceptual)
**Detection: open problem — left as an exercise; candidate signals are above.**

Why it is hard: a passive subscriber is, byte-for-byte after the handshake, a *well-behaved client that happens not to talk*. There is no malformed frame, no implausible kinematics, no forged affiliation, no emergency atom — none of the content-based themes apply, because there is no attacker-authored content. The only purchase is **behavioral/relational**, and every candidate signal has a benign twin. The most promising direction is **read/write-asymmetry profiling (T4 rate/volume)** combined with **cert↔self-marker binding (T1 cert/identity binding)**: does the cert that owns this session also own a live marker on the COP, and does the session emit self-PLI at a rate consistent with the fleet?

Sketch of the candidate logic:

```text
# CONCEPTUAL — per stream session keyed by TLS cert CN
for session in active_stream_sessions(port=8089):
    cn          = session.client_cert_cn
    in_events   = count_inbound_cot(session, window=15m)
    out_events  = count_outbound_cot(session, window=15m)
    self_pli    = count_outbound_self_marker(session, window=15m)   # how=m-g, uid==cn-owned
    has_marker  = cn_owns_live_uid_on_cop(cn)                        # cert<->UID binding

    rw_ratio    = in_events / max(out_events, 1)
    fleet_ratio = baseline_rw_ratio(group_of(cn))                   # learned per group

    if (rw_ratio  >> fleet_ratio          # consumes a lot, emits ~nothing
        and self_pli == 0                 # never self-reports
        and not has_marker):              # owns no marker on the COP
        raise("possible passive COP subscriber", cn, session)

    # corroborate, do not gate, on transport fingerprint:
    if ja3(session) in SCRIPTING_CLIENT_JA3 and session.takv is None:
        raise_weak("non-EUD TLS stack on broadcast subscription", cn)

# Out-of-band: CoT-shaped egress to a non-TAK destination is the loudest tell.
```

**Confounders / false positives:** legitimately read-mostly clients abound — a Web Map / WebTAK dashboard, an EUD with GPS disabled or markers hidden, a recovery/playback tool, a fleet-monitoring or analytics integration, a `pytak`-based read-only display the org actually runs, or a freshly connected client that has not yet sent its first PLI. Group scoping and short sessions further muddy any rate baseline, and JA3 fingerprints drift with library versions. Asymmetry-based detection therefore yields *candidates for review*, not verdicts; it cannot, on protocol evidence alone, distinguish hostile collection from a sanctioned passive viewer.

## Mitigations / hardening
- **Least-privilege subscription scoping.** Map each cert CN to the narrowest group / mission / data-feed it needs; avoid a catch-all broadcast channel that hands every connection the full COP. OpenTAKServer/Marti group and mission scoping is the primary lever.
- **Per-cert one-session / connection hygiene.** Limit concurrent sessions per CN and alert on a CN connecting from an unexpected place, so a stolen/cloned cert used for collection is more likely to collide with the legitimate device.
- **Cert lifecycle discipline.** Short cert validity, prompt revocation on device loss, and tight enrollment review shrink the pool of certs an adversary can quietly subscribe with. Treat the cert as a connection credential only — never assume it constrains behavior.
- **Sensitive-channel compartmentation.** Carry high-value SA (sensitive units, command chat) on separate missions/groups with explicit membership, so a generic enrolled cert does not see it by default.
- **Behavioral baselining as a control, not just a detector.** Track per-cert read/write asymmetry and self-marker presence operationally; investigate connections that consume the COP without ever appearing on it.
- **Egress controls.** Network policy that prevents EUD-side hosts from forwarding CoT-shaped traffic to non-TAK destinations raises the cost of the exfil step even when the subscription itself is permitted.

## Notes & open questions
- This is the authenticated server-fanout variant. The off-cert mesh analogue — sniffing unauthenticated UDP multicast `239.2.3.1:6969` — is a P0 collection problem with its own (network-layer) detection story; relates to the **T9 network/transport fingerprint** theme. See [TAK-COL-004](../TAK-COL-004-mesh-multicast-collection/) (Mesh SA Multicast Collection).
- Open question: can read-side activity be made auditable at all? Stream broadcast fanout is largely untracked compared to Marti REST data access; first-class per-subscriber read accounting would convert this from "open problem" to a tractable asymmetry alert.
- Open question: is there a stable, civ-tooling-resistant fingerprint separating a sanctioned passive viewer (WebTAK, analytics) from a hostile listener? On current evidence, no — which is why coverage here is **attack-only**.
- Relates to: cert↔identity binding techniques (the cert authenticates the *connection*, not behavior); [TAK-RPL-001](../TAK-RPL-001-stale-replay-ghost-persistence/) (Stale-CoT Replay / Ghost Persistence) and [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID Hijack / Position Overwrite) — a passive subscriber is the natural precursor to later last-write-wins overwrite or `t-x-d-d` delete attacks, since it first learns the live `uid` set to target.
