---
id: TAK-COL-004
title: Mesh Multicast Collection
tactic: Collection / Exfiltration
status: theoretical
coverage: both
position: P0
components: [ATAK-CIV, iTAK, WinTAK-CIV, mesh-SA, TAK-Protocol-v1, CoT-XML]
civ_tooling: true
tooling: [tcpdump, Wireshark, Zeek, Suricata, takproto, pytak, goatak]
detectability: medium
references:
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[Stevenson et al., Cursor on Target sensor network (PMC3615829)](https://pmc.ncbi.nlm.nih.gov/articles/PMC3615829/)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
---
# TAK-COL-004 — Mesh Multicast Collection

## Summary
On a shared L2/L3 segment, every ATAK/iTAK/WinTAK client running in mesh/Situational-Awareness mode periodically broadcasts its own Position Location Information (PLI) to the well-known multicast group **239.2.3.1:6969 over UDP, with no authentication and no encryption**. A passive adversary who can join (or simply receive) that multicast group harvests the *entire local COP*: every callsign, UID, team/role, device model, and live position/track of co-located operators — without ever connecting to a TAK Server, presenting a certificate, or emitting a single packet. The effect on the COP is purely confidentiality loss: the operators see nothing wrong, but their roster and movement are now in the adversary's hands.

## Preconditions / Required access
- **Threat-model position P0 (on-path / RF).** No TAK credentials of any kind. The adversary needs only to be on a network segment that carries the mesh multicast traffic: the same Wi‑Fi/SSID, the same Ethernet broadcast domain, a bridged hotspot, or any router/switch that forwards (or floods) IGMP group 239.2.3.1.
- No enrolled client cert (P1) is required — this is the distinguishing property of mesh SA. It bypasses the entire TLS/Marti trust model because mesh traffic never touches the server.
- Practically, the adversary also needs link-layer reach: associated to the WLAN, plugged into a mirrored/SPAN port, or operating a rogue AP/bridge. RF-layer capture of the underlying Wi‑Fi is an even lower bar where the link is open or the PSK is known.

## Attack
Mesh SA in the TAK ecosystem is designed for infrastructure-free operation: clients self-announce by emitting CoT directly to a fixed multicast group rather than to a server. The **trust assumption abused is that the local segment is itself trusted** — there is no per-message authentication, no confidentiality, and no membership control on 239.2.3.1:6969. Anyone who can receive the group receives everyone's PLI.

On the wire the payload is **TAK Protocol v1**: a `TakMessage` protobuf framed with the mesh magic header `0xbf 0x01 0xbf`. Older or mixed deployments still emit **legacy CoT XML** to the same group. Either way the content is a standard CoT `<event>` whose `<detail>` carries `contact` (callsign, endpoint), `__group` (team color + role), `takv` (device/platform/version), `track` (course/speed), and `status` (battery) — i.e. a complete identity-and-movement record per operator.

Collection is entirely passive: join the group (`IP_ADD_MEMBERSHIP`) or sniff promiscuously, decode the frames (takproto/node-CoT do this off the shelf), and persist `uid → callsign → __group → position → track` over time. Because PLI is re-broadcast on a periodic SA timer, dwelling on the segment yields a continuously updated local order-of-battle and per-UID movement history. No runnable collector is provided here; lab PoCs live elsewhere in the repo.

### Illustrative artifact (lab-only, fabricated)
Decoded legacy-CoT form of one captured mesh PLI (the protobuf `TakMessage` carries the same fields):

```xml
<event version="2.0" uid="ANDROID-deadbeef" type="a-f-G-U-C"
       time="2026-06-20T12:00:00Z" start="2026-06-20T12:00:00Z"
       stale="2026-06-20T12:01:15Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="210.0" ce="9.0" le="9.0"/>
  <detail>
    <contact callsign="LAB-ALPHA" endpoint="*:-1:stcp"/>
    <__group name="Cyan" role="Team Member"/>
    <takv device="Fake Pixel" platform="ATAK-CIV" os="34" version="5.x-lab"/>
    <track course="183.4" speed="1.2"/>
    <status battery="74"/>
    <precisionlocation geopointsrc="GPS" altsrc="GPS"/>
  </detail>
</event>
```

Raw capture would begin with the mesh frame header (fabricated, truncated):

```
ETH dst 01:00:5e:02:03:01  IP dst 239.2.3.1  UDP dport 6969
payload: bf 01 bf <protobuf TakMessage ...>
```

## Observable artifacts
This is a passive-receive attack, so the strongest signals come from the *network fabric*, not from host or server telemetry:

- **On the wire (segment monitoring / SPAN port):** UDP datagrams to `239.2.3.1:6969`. The destination MAC for that group is the well-known multicast `01:00:5e:02:03:01`. Genuine senders are the operators' devices; the collector itself is *silent on the application layer* but is observable at L2:
  - an **IGMP membership report** for group 239.2.3.1 originating from an unexpected MAC/IP (a host that should not be a TAK endpoint joining the SA group);
  - on switches with IGMP snooping, a **new group member appearing on a port** that has no enrolled TAK device;
  - on shared/RF media, a station in **promiscuous/monitor mode** (harder to see, but association tables and probe behavior may betray it).
- **Application-layer fingerprint of the traffic itself:** the `0xbf 0x01 0xbf` magic + protobuf framing (or legacy `<event>` XML) on cleartext UDP — useful to *locate* mesh SA segments and to confirm that PLI is flowing unencrypted in the first place.
- **Cross-source:** a UID/callsign that appears *only* on the mesh (never on the server's `takserver-messaging.log`) tells you which operators are exposed via mesh but invisible to server-side controls — these are exactly the records a mesh collector can take that server-side detections (cert binding, audit logs) will never see.
- **Absence is itself a signal:** because the collector need not transmit, the *expected* defender position is the monitored segment, not the endpoints. If no segment monitor exists, the attack leaves essentially no host/server trace.

## Detection (conceptual)
Detection is **network-segment based**, not server based — the flagship cert↔callsign binding theme (T1) does not apply because mesh traffic carries no cert at all, which is precisely why mesh is the gap. The realistic detective controls are **network/transport fingerprinting (T9)** plus **multicast membership anomaly detection**.

Two complementary logics:

1. **Identify and inventory mesh SA traffic.** A Zeek/Suricata-style signature matches UDP to `239.2.3.1:6969` and the `0xbf 01 bf` framing (or `<event` XML), so the defender at least *knows* unencrypted PLI is on the wire and which segments carry it.
2. **Flag unexpected group members.** Maintain an allowlist of MAC/IP endpoints that are legitimately TAK devices. Alert when a host outside that allowlist sends an IGMP join for 239.2.3.1, when a new member appears on an unexpected switch port (IGMP-snooping telemetry), or when an endpoint receives the group but never transmits PLI (receive-only = candidate collector).

```
# Pseudocode — runs on a segment sensor / SPAN port, not the server
ALLOWLISTED = set(known TAK device MAC/IP on this segment)

on igmp_membership_report(host_mac, host_ip, group):
    if group == 239.2.3.1 and (host_mac, host_ip) not in ALLOWLISTED:
        alert("unexpected member joined mesh SA group", host_mac, host_ip)

on udp_packet(pkt):
    if pkt.dst == 239.2.3.1 and pkt.dport == 6969:
        if pkt.payload[0:3] == b"\xbf\x01\xbf" or pkt.payload.startswith(b"<event"):
            mark_segment_as_mesh_SA(pkt.ingress_port)        # inventory
            record_sender(pkt.src_mac)                        # who transmits PLI

# receive-only heuristic: joined the group but never sourced a PLI frame
periodically:
    for host in members(239.2.3.1):
        if host not in senders_seen_window() and host not in ALLOWLISTED:
            alert("receive-only mesh subscriber (candidate collector)", host)
```

**Confounders / false positives:** legitimate mesh use is *exactly* this traffic, so the signature alone cannot distinguish operator from collector — it only locates the exposure. Many valid devices receive without recently transmitting (app backgrounded, SA timer skew, a TAK-aware display/ATAK-forwarder, a mission-recording laptop), producing receive-only false positives. IGMP snooping is often disabled on small/ad-hoc networks, and on open Wi‑Fi or a rogue AP the collector may never issue a visible join at all (raw monitor-mode capture). Promiscuous-mode detection is unreliable. Net: detectability is **medium** and degrades to **low** on unmanaged/RF segments.

## Mitigations / hardening
- **Prefer server-mediated SA over mesh** where infrastructure exists: route PLI through the mutually-authenticated TLS stream (8089) so confidentiality and the cert trust model apply, and disable/limit mesh broadcast on sensitive operations.
- **Treat the mesh segment as hostile.** Put TAK devices on an isolated VLAN/SSID with WPA3 (or per-user PSK/802.1X), enable **IGMP snooping** and querier control so multicast does not flood, and block 239.2.3.1 at routed boundaries so it cannot leave the intended segment.
- **Network monitoring as the primary control:** SPAN/TAP the TAK VLAN, run the membership-anomaly + 0xbf-framing signatures above, and alert on unexpected joiners. This is the only place this attack is observable.
- **Reduce PLI value at rest:** shorten SA broadcast intervals where bandwidth allows is *not* a mitigation (more data, not less); instead minimize identifying `detail` (e.g. avoid unnecessary `takv`/`status` leakage) and rotate callsigns/UIDs per operation so a snapshot ages out faster.
- Recognize the residual limit: mesh SA has **no cryptographic confidentiality** at the protocol layer, so any device on the segment is in scope. Link-layer isolation is the real boundary.

## Notes & open questions
- The defining gap is that mesh SA sits entirely *outside* the server trust model — none of the server-side detection themes (cert binding, audit logs, rate anomalies) can see it. This makes it the collection counterpart to spoofing techniques that also exploit the unauthenticated mesh channel.
- Relates to mesh-injection techniques such as [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/) (same unauthenticated 239.2.3.1:6969 channel, opposite direction — write vs. read), and to on-path collection on shared/cleartext segments via [TAK-COL-003](../TAK-COL-003-cleartext-cot-interception/) and [TAK-CMD-001](../TAK-CMD-001-rogue-relay-server/).
- Open problem: passive collector identification with high precision. Receive-only and monitor-mode collectors are at the edge of detectability; distinguishing a malicious subscriber from a benign quiet device on a shared segment is unsolved without endpoint allowlisting or RF-layer geolocation.
