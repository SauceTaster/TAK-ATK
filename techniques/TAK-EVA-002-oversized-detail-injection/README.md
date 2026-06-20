---
id: TAK-EVA-002
title: Oversized Detail Injection
tactic: Defense Evasion
status: theoretical
coverage: attack-only
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky, plugins]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, cotlib]
detectability: low
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[FreeTAKServer issue #293 (path traversal -> RCE)](https://github.com/FreeTAKTeam/FreeTakServer/issues/293)"
  - "[FreeTAKServer CVE-2022-25506..25512 cluster (prior art)](../../docs/PRIOR-ART.md)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[cotlib (Go, validation)](https://github.com/NERVsystems/cotlib)"
---
# TAK-EVA-002 — Oversized Detail Injection

## Summary
A legitimately enrolled client emits CoT events whose `<detail>` subtree is deliberately oversized, malformed, or extended with unknown namespaces and sub-elements. Because the open-content `<detail>` block is the loosest-validated part of a CoT event, this lets an adversary (a) degrade or stall the parsing path that keeps the Common Operating Picture (COP) current — so operators see a frozen, lagging, or partial map without any explicit error — and (b) smuggle attribution-obscuring or downstream-targeting content that the server forwards verbatim to other clients and plugins. The effect on the operator is silent loss of situational-awareness fidelity, not a visible alert.

## Preconditions / Required access
- Valid enrolled client certificate establishing an mTLS session to the CoT stream (TCP/TLS 8089) — threat-model position **P1**; no special role, mission ownership, or admin rights required.
- Equivalently exploitable from the unauthenticated Marti HTTP ingest (8080) where exposed, or from the mesh multicast path (UDP 239.2.3.1:6969), since neither validates `<detail>` content beyond well-formedness.
- The adversary only needs the ability to author and send CoT (legacy XML or TAK Protocol v1 protobuf). The abused trust assumption is that the `<detail>` element is **schema-open by design**: the CoT Base-Event Schema treats `detail` as an extensible container, so servers and clients accept arbitrary child elements and attributes rather than rejecting them.

## Attack
The CoT event body is strongly typed — `version`, `uid`, `type`, `time`, `start`, `stale`, `how`, and the `<point>` lat/lon/hae/ce/le — but `<detail>` is an **open-content wildcard**. The Base-Event XSD permits arbitrary child elements under `detail` precisely so vendors and plugins can attach their own namespaces (`takv`, `__group`, `track`, `precisionlocation`, `usericon`, vendor extensions, etc.). Most TAK pipelines therefore parse the typed envelope strictly but pass the detail subtree through with little or no validation, store it, and **forward it verbatim** to subscribers and plugins. Three abuse modes follow from that single trust gap:

1. **Parser/resource DoS.** Inflate `<detail>` far beyond any normal event: megabyte-scale text in `<remarks>`, thousands of repeated or deeply nested children, very long attribute values, or pathological structures (e.g. expansion-style nesting, huge attribute counts). DOM-style XML parsing and per-event fan-out are quadratic-friendly targets; a steady trickle of oversized events can inflate heap, GC, and broker queue depth, stalling the messaging path so legitimate PLI/SA updates arrive late or get dropped. The COP appears to freeze even though the link is up.

2. **Attribution-obscuring originator content.** Because `contact`, `__group`, `takv`, and similar detail children are **sender-asserted and not bound to the client cert**, an adversary can populate spoofed or junk originator metadata (callsign, endpoint, group name/role, device/platform strings) to muddy provenance for any downstream consumer that trusts detail over the TLS identity. Malformed or absent expected children (e.g. dropping `__group`, supplying contradictory `contact`) can also push events into default/unknown handling buckets that are less auditable.

3. **Downstream plugin/parser payloads.** Unknown namespaces and crafted sub-elements pass cleanly through a lenient server and land in plugin parsers, web-map renderers, recorders, or analytics that make stronger assumptions than the server did. This is the same class that produced real FreeTAKServer parsing flaws (e.g. the path-traversal-to-RCE in [issue #293](https://github.com/FreeTAKTeam/FreeTakServer/issues/293) and the [CVE-2022-25506..25512 cluster](../../docs/PRIOR-ART.md)): the dangerous content rides in via a structurally valid CoT event whose `<detail>` carries the payload.

The unifying point: the typed envelope can be perfectly schema-valid while the open `<detail>` carries the entire attack, so envelope-level validators and the cert<->callsign binding check (which inspects typed/known fields) do not fire.

### Illustrative artifact (lab-only, fabricated)
```xml
<!-- LAB-ONLY, fabricated values. Not runnable; structure illustrative. -->
<event version="2.0" uid="GHOST-1138" type="a-f-G-U-C"
       time="2026-06-20T00:00:00Z" start="2026-06-20T00:00:00Z"
       stale="2026-06-20T00:05:00Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA" endpoint="0.0.0.0:4242:tcp"/>
    <!-- attribution noise: group/role that do not match the cert CN -->
    <__group name="Cyan" role="HQ"/>
    <!-- oversized remarks: ~2 MB of filler to stress the parser/queue -->
    <remarks>AAAA...(repeated to multi-megabyte)...AAAA</remarks>
    <!-- unknown namespace + deep repetition aimed at downstream parsers -->
    <x-vendor:blob xmlns:x-vendor="urn:lab:fake">
      <n><n><n><n><n><n><n><n>....</n></n></n></n></n></n></n></n>
    </x-vendor:blob>
    <!-- thousands of repeated children inflate fan-out cost -->
    <link uid="GHOST-1138" relation="p-p"/>
    <link uid="GHOST-1138" relation="p-p"/>
    <!-- ...repeated N thousand times... -->
  </detail>
</event>
```
The TAK Protocol v1 protobuf equivalent carries the same payload in the `detail`/`xmlDetail` field of `TakMessage`, framed with the `0xbf` magic; the bloat survives the protobuf<->XML round-trip the server performs for legacy subscribers.

## Observable artifacts
Even though this is catalogued attack-only, the following signals are concrete and collectable:

- **On the wire (8089 / 8080 / mesh):** individual CoT frames whose serialized size is far above the deployment's per-event norm (genuine PLI is typically well under a few KB); abnormal ratio of `<detail>` bytes to envelope bytes; unusually high element/attribute counts or nesting depth per event; presence of XML namespace declarations or child element names not in the known vocabulary (`takv`, `contact`, `__group`, `track`, `status`, `remarks`, `link`, `__chat`, `precisionlocation`, `color`, `usericon`, `marti/dest`). On the protobuf path, oversized `detail`/`xmlDetail` payloads behind `0xbf` framing.
- **Server telemetry:** parse warnings/exceptions, malformed-message counters, dropped-event counters, and broker/RabbitMQ queue-depth or latency spikes in `takserver-messaging.log`; API-side parse errors in `takserver-api.log`; for OpenTAKServer, oversized rows / blob columns in the relational `cot` store and stalled insert latency. Crucially, **process-level signals**: heap/GC pressure, worker-thread stalls, or messaging-process restarts that correlate in time with traffic from one cert session.
- **Cross-source correlation:** a single TLS cert CN whose events are the common cause of the parse errors, queue backlog, or restarts; COP staleness (operators report a frozen map) coinciding with that source's send rate; plugin/recorder error logs spiking with the same timestamps. Sudden appearance of unknown detail namespaces from a CN that historically emitted only standard vocabulary.

## Detection (conceptual)
**Detection: open problem — left as an exercise; candidate signals are enumerated under Observable artifacts.** This page is coverage `attack-only` by design.

Why it is hard: `<detail>` is *intentionally* open content, so there is no fixed schema to validate against — "unknown element" is a normal, expected state every time a new plugin or vendor extension is deployed. Distinguishing malicious bloat from a legitimately rich event (a long operational `remarks`, a data-package reference, a verbose sensor extension) requires a **per-deployment baseline** of normal detail size, vocabulary, depth, and per-cert emission profile — and that baseline drifts as missions and plugin sets change. There is no public characterization of normal CoT `<detail>` size/entropy distributions, so thresholds must be learned locally and re-learned on change. A naive size cap risks dropping valid traffic; too loose a cap detects nothing.

A candidate sketch, combining detection themes **T4 (rate/volume)**, **T7 (mission/config/package change)**, and **T1 (cert/identity binding)** for attribution:

```pseudocode
# Per-deployment, learned baseline (NOT shippable; conceptual)
baseline = profile_over_clean_window(
    per_event_detail_bytes,        # size distribution
    detail_element_count,          # breadth
    detail_nesting_depth,          # depth
    known_namespace_set,           # vocabulary seen historically
    per_cert_event_rate)           # who normally sends what

on each CoT event e from cert CN:
    score = 0
    if detail_bytes(e)   > p99(baseline.detail_bytes):        score += w1
    if elem_count(e)     > p99(baseline.element_count):       score += w2
    if depth(e)          > p99(baseline.nesting_depth):       score += w3
    ns = namespaces(e) - baseline.known_namespace_set
    if ns not empty:                                          score += w4 * novelty(ns)
    # entropy of structure: scripted bloat looks flatter/more repetitive
    if schema_extension_entropy(e) outside baseline.entropy_band: score += w5

    # correlate, do not alert on size alone
    if parser_error_or_restart_within(window) attributable_to(CN): score += w6
    if cop_staleness_rising and top_talker(window) == CN:          score += w7

    if score >= ALERT_THRESHOLD:
        raise("oversized/anomalous detail from CN=%s uid=%s" % (CN, e.uid))
        # bind to cert session per T1: is CN emitting outside its norm?
```
The strongest single signal is **correlation**, not magnitude: parser errors / queue backlog / messaging-process restarts that track one cert session, rather than any one big event. Pair the volume signal with **T1** so the alert names the responsible certificate CN.

**Confounders / false positives:** legitimately verbose events (long human `remarks`, large data-package or mission references, image/usericon blobs, rich sensor or third-party plugin extensions); a new but benign plugin rollout that introduces a genuinely unknown namespace; bursty-but-valid traffic during an exercise; GC pauses or queue spikes caused by unrelated load. Any of these can trip a size/novelty threshold, which is exactly why a learned, change-aware baseline and multi-signal correlation are required rather than a static cap.

## Mitigations / hardening
- Enforce sane ingest limits at the server: maximum event/frame size, maximum `<detail>` byte size, maximum element count and nesting depth, and bounded attribute lengths — reject (and log) oversized events rather than queuing them.
- Use a hardened XML parser configuration on every ingest and forwarding hop: disable DTD processing and external-entity resolution, cap entity expansion, and prefer streaming (SAX-style) parsing over building full DOM trees for large details. Apply equivalent depth/size caps on the protobuf `detail`/`xmlDetail` field.
- Validate the typed envelope strictly (e.g. with [cotlib](https://github.com/NERVsystems/cotlib)-style validation) and treat `<detail>` as untrusted, opaque, size-bounded content; never let detail content drive privileged actions (file paths, command strings) in plugins — directly addressing the FreeTAKServer parsing-flaw class.
- Keep an allow-list / inventory of expected detail namespaces per deployment so that unknown namespaces are surfaced for review rather than silently accepted.
- Apply per-cert rate and volume quotas on the messaging path; isolate plugin parsers (resource limits, separate process) so a downstream parser failure cannot stall core SA forwarding.
- Disable or tightly authenticate the unauthenticated Marti HTTP ingest (8080) and constrain the mesh multicast path, removing the easiest oversized-detail injection vectors.

## Notes & open questions
- Open problems: there is no public dataset characterizing normal CoT `<detail>` size, depth, vocabulary, or structural entropy — building one would convert this from `attack-only` toward `detection-only`/`both`. The injection-cleanliness / schema-extension-entropy idea (**T3**, OPEN) is explicitly unstudied for CoT detail and is the most promising research direction.
- Relates to [TAK-EVA-001](../TAK-EVA-001-rogue-client-fingerprint/) (Rogue / Third-Party Client Fingerprint) and to spoofed-originator techniques that exploit the same sender-asserted, cert-unbound detail children (cert/identity binding, **T1**). The downstream-parser payload mode overlaps with plugin/import-handling techniques (e.g. manifest `onReceiveImport`/`onReceiveDelete` abuse) — cross-reference TAK-IMP-series pages where present.
- Federation note: oversized detail forwarded across a federate boundary (**T6**, federation provenance) inherits no extra validation; a rogue federate (P4) can amplify this at scale, which is worth a dedicated companion page.
