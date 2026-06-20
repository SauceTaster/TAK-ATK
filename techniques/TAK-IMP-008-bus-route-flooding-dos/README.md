---
id: TAK-IMP-008
title: Bus Route Flooding DoS
tactic: Deception / Impact
status: observed
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, curl]
detectability: high
references:
  - "[FreeTAKServer CVE-2022-25508 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2022-25508)"
  - "[FreeTAKServer issue #293 (path traversal -> RCE)](https://github.com/FreeTAKTeam/FreeTakServer/issues/293)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
---
# TAK-IMP-008 — Bus Route Flooding DoS

## Summary
The Common Operating Picture (COP) freezes, lags, or goes blank for every connected
operator: PLI updates stop arriving, the map stutters, and on heavy clients the app may
drop the stream entirely. The adversary achieves this by saturating the server's message
**bus** — either flooding high-rate CoT events through a normal authenticated stream, or
(on FreeTAKServer 1.9.8) abusing the **unauthenticated** route-management REST endpoint
([CVE-2022-25508](https://nvd.nist.gov/vuln/detail/CVE-2022-25508)) to mass-create or
poison drawing/route objects until the broker, the relational store, and every subscriber
choke on the firehose. Unlike a precision spoof, this is a blunt availability attack: the
COP is denied to all, not deceived.

## Preconditions / Required access
- **Flooding variant:** a valid enrolled client cert and an established CoT stream on
  TCP/TLS 8089 (**P1**); no special role. A single authenticated connection is enough — the
  server fans every accepted event out to all subscribers, so write-amplification works in
  the attacker's favor. Mesh/multicast flooding on cleartext UDP 239.2.3.1:6969 needs no
  cert at all (**P0**), but is link-local and does not touch the server bus.
- **Route-creation variant (CVE-2022-25508):** **no auth at all** against a FreeTAKServer
  1.9.8 API endpoint (default `:8080`-class REST surface). The vulnerable `/ManageRoute`
  family does not require a cert or session, so this is effectively **P0/unauth** despite
  targeting the server directly.
- Knowledge of the endpoint or stream is trivial: exposed FTS/TAK Server instances are
  discoverable (see [TAK-DIS-002](../TAK-DIS-002-exposed-server-datapackage-discovery/)), and the CoT stream port is standard.

## Attack
The shared trust assumption abused is that **the server treats an authenticated (or, on
vulnerable FTS, any) producer as cooperative and applies no per-producer rate, quota, or
fan-out budget.** CoT is a publish/subscribe bus; one writer can compel work on every
reader.

1. **High-rate CoT flooding (P1).** An authenticated client opens the 8089 stream and emits
   CoT events as fast as the socket allows — thousands of distinct `uid`s per second (ghost
   atoms `a-f-G`/`a-h-G`), or rapid mutations of a few UIDs. The server parses, brokers, and
   re-serializes each event to every subscriber, and many persist to the relational CoT
   store. Cost is borne server-side (CPU/heap, broker queue depth) and client-side (each
   ATAK/WinTAK must render the deluge). Legacy XML payloads are especially expensive: XML
   parsing dominates, and an oversized or deeply-nested `<detail>` inflates per-event cost.

2. **Mass route/drawing creation (FTS 1.9.8, CVE-2022-25508).** FreeTAKServer 1.9.8 exposes
   route management over REST without authentication. An attacker scripts repeated
   `POST /ManageRoute/postRoute` calls, each creating a persistent `u-d-*` drawing/route
   object that is then broadcast to all clients and written to the FTS data store.
   "Route poisoning" is the variant where created routes carry malformed, gigantic, or
   self-referential geometry so each one is disproportionately costly to store and render.
   Because the endpoint is unauthenticated, there is no cert to attribute or revoke; a flat
   loop exhausts the box. (This is the same FTS 1.9.x API-trust failure family as the
   path-traversal RCE in [issue #293](https://github.com/FreeTAKTeam/FreeTakServer/issues/293)
   and the sibling [CVE-2022-2550x cluster](../../docs/PRIOR-ART.md).)

3. **Amplification.** Both variants exploit fan-out: N subscribers multiply one inbound
   event into N outbound deliveries plus N client renders, so modest attacker bandwidth
   produces server- and fleet-wide load.

### Illustrative artifact (lab-only, fabricated)
```http
POST /ManageRoute/postRoute HTTP/1.1
Host: lab.invalid:8080
Content-Type: application/json
Connection: keep-alive

{ "uid": "GHOST-1138-route-000001", "callsign": "LAB-ALPHA",
  "startPoint": "0.0,0.0", "endPoint": "12.3456,-98.7654",
  "routeColor": "-1", "method": "Driving" }
```
```xml
<!-- Flooding variant: one of thousands of throwaway ghost atoms/sec on the 8089 stream -->
<event version="2.0" uid="ANDROID-deadbeef-000042" type="a-f-G"
       time="2026-06-20T17:00:00Z" start="2026-06-20T17:00:00Z"
       stale="2026-06-20T17:00:01Z" how="m-g">
  <point lat="0.0" lon="0.0" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail><contact callsign="LAB-ALPHA"/><__group name="Cyan" role="Team Member"/></detail>
</event>
```

## Observable artifacts
- **On the wire (8089):** sustained, abnormally high CoT events/sec from a **single** TLS
  session; a flood of distinct, short-lived `uid`s (ghost atoms) or a tight mutation loop on
  few UIDs; near-uniform inter-arrival timing (machine cadence, no human jitter); JA3 of the
  producer matching an injector (pytak/takproto/goatak) rather than a genuine ATAK client.
- **On the wire (REST):** rapid repeated `POST /ManageRoute/postRoute` (or sibling
  `/ManageRoute/*`) requests from one source IP, frequently **without** a client cert /
  session — anomalous against a baseline where legitimate route creation is rare and
  operator-paced.
- **Server telemetry:** `takserver-messaging.log` / `takserver-api.log` (FTS API logs) show
  the request/event storm; broker (RabbitMQ) queue depth and consumer lag climb; the
  relational CoT/route store row-insert rate spikes; CPU and JVM/Python heap climb in tight
  correlation with one connection or one source IP.
- **Cross-source:** clients report COP freeze/stutter or stream drops at the same wall-clock
  time the server load and ingest rate spike — the defining co-occurrence that separates an
  attack from organic growth.
- **Disambiguation signal:** taky has a *known* XML-parser memory leak that produces a
  **gradual** memory climb under *normal* traffic; this attack produces a load climb that is
  **rate-correlated to a specific producer** and abates when that producer is cut. Use the
  per-source correlation to tell the two apart.

## Detection (conceptual)
Primary signal is **rate/volume anomaly** (T4): per-cert (or per-source-IP) event and
unique-UID rates, plus broker queue depth and server resource use, all keyed back to the
responsible session. Layer **network/transport fingerprinting** (T9) — JA3 of an
injector on 8089, and unauthenticated `/ManageRoute/postRoute` calls — and
**injection-cleanliness** (T3): a flood's inter-arrival times are too regular and its
ghost atoms lack GPS jitter. Bind every spike to a cert/IP via **cert↔session binding**
(T1) so response can target one connection rather than degrading the whole service.

```text
# pseudocode — broker tap / SIEM enrichment + server-metric join
ev_rate = {}; uid_set = {}; route_calls = {}
for ev in cot_stream:                       # 8089 producers
    src = tls_session_cn(ev) or src_ip(ev)
    ev_rate.bump(src, window="10s")
    uid_set[src].add(ev.uid)
    if ev_rate.rate(src) > EVENT_RATE_MAX or len(uid_set[src]) > UNIQUE_UID_MAX:
        if interarrival_too_regular(src) or not has_gnss_jitter(ev):   # T3
            ALERT("CoT flood DoS", src=src, eps=ev_rate.rate(src),
                  uniq_uids=len(uid_set[src]), ja3=ja3(src))

for req in rest_requests:                    # FTS / Marti REST surface
    if req.path.startswith("/ManageRoute/postRoute"):
        route_calls.bump(req.src_ip, window="10s")
        if req.auth is None:                                          # CVE-2022-25508
            ALERT("unauth mass route creation", src=req.src_ip,
                  rate=route_calls.rate(req.src_ip))
        elif route_calls.rate(req.src_ip) > ROUTE_CALL_MAX:
            ALERT("route-creation flood", src=req.src_ip)

# join server health to a producer; distinguish taky's slow parser leak
if server_cpu_high() or broker_queue_depth() > QUEUE_MAX:
    top = argmax_producer(ev_rate, route_calls)
    if top.rate_correlates_with_load():
        ALERT("resource exhaustion attributable to producer", src=top)
    else:
        WARN("load climb w/o single producer — check taky XML-parser leak / organic growth")
```
Detectability is **high**: the volume and per-source correlation are unmistakable, and the
unauth route-creation pattern is structurally distinctive. The work is in baselining normal
event/route rates per deployment and in attribution, not in spotting the surge.

**Confounders / false positives:** legitimate bursty traffic (a large exercise spinning up,
bulk mission import, a reconnecting fleet replaying SA), a single chatty but benign sensor
gateway, server-side load from unrelated causes (backups, GC pauses), and — most
importantly — taky's known XML-parser memory leak, which mimics exhaustion but is a
*gradual, traffic-independent* climb rather than one rate-correlated to a producer. Always
confirm the producer-correlation before declaring an attack.

## Mitigations / hardening
- **Patch / upgrade FreeTAKServer off 1.9.8** to remediate CVE-2022-25508 and the sibling
  [CVE-2022-2550x cluster](../../docs/PRIOR-ART.md); do not expose the FTS REST/route surface to untrusted networks.
  Require authentication on all management endpoints.
- **Per-producer rate limiting and quotas** at the broker: cap events/sec, unique-UID
  creation rate, and route/drawing creation rate per cert/session; shed or queue-drop excess
  rather than fanning it out to every subscriber.
- **Reject pathological payloads at ingest:** bound `<detail>` size/nesting and route
  geometry vertex count; drop oversized or malformed events before they reach the store.
- **Resource isolation and backpressure:** bound broker queue depth, apply per-connection
  memory limits, and prefer dropping a misbehaving connection over global degradation.
- **Monitoring + auto-response:** alert on per-source event/route-rate and broker queue
  depth; allow operators to quarantine or disconnect a single offending cert/IP without
  taking down the service. Keep audit logging (`marti_data_access_audit_log`) enabled — its
  silent disabling is itself an anti-forensics signal.
- **Network exposure:** keep 8089 and the REST surface off the public Internet; front with a
  firewall/allowlist so unauth attackers cannot reach `/ManageRoute` at all.

## Notes & open questions
- Relates to **[TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/)** (ghost-unit injection — the flood reuses the same ghost-atom
  primitive at scale), **[TAK-IMP-005](../TAK-IMP-005-forced-marker-removal/)** (forced removal — both abuse unbounded server fan-out
  of sender-asserted content), and **[TAK-DIS-002](../TAK-DIS-002-exposed-server-datapackage-discovery/)** (exposed-server discovery — how an
  attacker finds the unauth FTS REST surface in the first place).
- Open question: precise per-deployment thresholds. The events/sec and route/sec ceilings
  that tip TAK Server vs. OpenTAKServer vs. FreeTAKServer vs. taky into degradation differ by
  broker, persistence backend, and subscriber count and are worth lab characterization.
- Open question: injection-cleanliness (T3) for *flood* detection is an open problem —
  no published study models genuine vs. scripted CoT inter-arrival/jitter distributions, so
  the regularity test above is a heuristic pending empirical baselining.
- Open question: does "route poisoning" with self-referential or huge geometry cause
  *persistent* COP damage (corrupt stored objects that re-broadcast on every client
  reconnect) beyond the transient DoS? Behavior likely differs across FTS versions.
