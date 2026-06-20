---
id: TAK-COL-003
title: Cleartext CoT Interception
tactic: Collection / Exfiltration
status: theoretical
coverage: both
position: P0
components: [tak-server, atak-civ, itak, wintak-civ, opentakserver, freetakserver, taky]
civ_tooling: true
tooling: [tcpdump, wireshark, pytak, takproto, ettercap, bettercap]
detectability: medium
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
---
# TAK-COL-003 — Cleartext CoT Interception

## Summary
Where a TAK Server (or self-hosted variant) exposes a plaintext TCP CoT input — the classic non-TLS streaming port, conventionally 8088 — every EUD that connects to it speaks CoT XML in the clear. An on-path adversary who can observe that segment harvests the entire Common Operating Picture as it streams: position-location information (PLI) for every callsign, GeoChat traffic, group membership, device fingerprints from `takv`, and frequently endpoint credentials or enrollment material carried in the same flows. Because the channel has no integrity protection either, a same-segment attacker can also tamper in transit — silently rewriting coordinates, affiliation, or chat before they reach the server and fan out to the rest of the COP. The operator sees a normal, trusted map while a passive listener mirrors it.

## Preconditions / Required access
- **On-path or on-segment position (P0).** The adversary must observe (passive read) or sit in the forwarding path (active tamper) of traffic between an EUD and the plaintext listener: shared L2 (open/weak Wi-Fi, hub/SPAN, ARP/NDP spoof), a compromised intermediate router, a rogue AP, or any tap on the wired path.
- **A plaintext CoT listener actually enabled** on the server. In TAK Server this is a non-TLS `<input>` in `CoreConfig.xml` (e.g. a TCP `auth="anonymous"` input bound to 8088). Self-hosted stacks (OpenTAKServer, FreeTAKServer, taky) commonly ship or document a cleartext TCP port for convenience and lab use.
- **At least one EUD configured to use it.** Civilian onboarding (hand-typed server entries, QR/data-package presets, "it just works" troubleshooting) regularly points clients at the cleartext port. No client cert, role, or server foothold is required of the attacker — the trust being abused is purely "this link is private."

## Attack
The abused trust assumption is **transport confidentiality and integrity by assumption rather than by mTLS**. The hardened TAK path (TCP/TLS 8089, mutual-TLS) binds the connection to an X.509 client cert and encrypts the stream. A plaintext input throws all of that away: CoT XML traverses the wire as readable UTF-8, with no encryption, no server authentication, and no message integrity. The CoT framing makes parsing trivial — legacy XML events are newline/`</event>`-delimited, and even TAK Protocol v1 stream framing (`0xbf <varint len>` + protobuf `TakMessage`) is openly documented and decoded by off-the-shelf `takproto`.

**Passive collection.** A listener on the segment reassembles the TCP stream and reads every `<event>`: `point` lat/lon/hae for each `uid`, `contact` callsign and `endpoint`, `__group` name/role, `takv` device/platform/version, `track` course/speed, `status` battery, and `__chat`/`remarks` GeoChat bodies. Over minutes this yields a full roster, live track history, and the social graph of who talks to whom. Where the same plaintext channel or adjacent HTTP (Marti 8080, frequently unauthenticated) carries enrollment, data packages, or auth tokens, those are captured too.

**Active tamper (same primitive, in the forwarding path).** With no integrity check, an inline attacker can edit events before relay: shift a friendly unit's `point`, flip the affiliation character in `type` (e.g. `a-f-G` -> `a-h-G`), drop or forge `__chat`, or inject a fabricated `b-a-o-*` alert. Because CoT is last-write-wins per `uid`, a tampered event with the victim's own `uid` overwrites the legitimate one server-side and propagates to all subscribers. (Mechanism only; no runnable injector here — lab PoCs live elsewhere in the repo, see [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/).)

### Illustrative artifact (lab-only, fabricated)
A single PLI event as it appears in cleartext on the wire (fabricated values):
```xml
<?xml version="1.0"?>
<event version="2.0" uid="ANDROID-deadbeef" type="a-f-G-U-C"
       time="2026-06-20T14:03:11Z" start="2026-06-20T14:03:11Z"
       stale="2026-06-20T14:04:11Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="40.0" ce="3.5" le="9.0"/>
  <detail>
    <contact callsign="LAB-ALPHA" endpoint="10.0.0.5:4242:tcp"/>
    <__group name="Cyan" role="Team Member"/>
    <takv device="Fabrik X1" platform="ATAK-CIV" version="5.0.0-FAKE"/>
    <track course="271.4" speed="1.2"/>
    <status battery="73"/>
    <remarks>nominal</remarks>
  </detail>
</event>
```
A `tcpdump` capture on the segment (illustrative, fake host/port):
```
$ tcpdump -A -i eth0 'tcp port 8088 and host 10.0.0.5'
... 10.0.0.5.4242 > 10.0.0.9.8088: Flags [P.], length 412
<event version="2.0" uid="ANDROID-deadbeef" type="a-f-G-U-C" ...
```
The payload is plainly human-readable — no decryption step required.

## Observable artifacts
**On the wire (the strongest signals):**
- CoT XML (`<event ...><point .../><detail>...`) visible in cleartext on any non-8089 TCP port, or TAK Protocol framing magic `0xbf` on a port where no TLS `ClientHello`/`ServerHello` ever appears.
- TCP sessions to a CoT-class port that carry application data with **no preceding TLS handshake** — NetFlow/Zeek `conn` records to the port with zero matching `ssl` records.
- EUDs establishing long-lived TCP connections to a port other than 8089 (the conventional mTLS input).
- On an active-tamper segment: L2 anomalies that enable on-path position — ARP/NDP cache churn, duplicate MACs, gratuitous ARP storms, rogue DHCP/AP beacons.

**Server / config telemetry:**
- A non-TLS `<input>` present and enabled in `CoreConfig.xml` (e.g. `protocol="tcp"`, `auth="anonymous"`, no `tls`/keystore) — a static config-state signal, independent of any live capture.
- `takserver-messaging.log` showing client connections accepted on the plaintext input; connection source addresses that don't match the expected EUD population.
- OpenTAKServer / FreeTAKServer / taky listener config or startup logs advertising a cleartext TCP CoT port.

**Cross-source:**
- The same `uid`/callsign observed on a plaintext path and on the mTLS path — indicating a client mis-provisioned onto cleartext, the prime interception target.
- For tamper: server-side events whose content (position jump, affiliation flip, forged alert) is implausible for that `uid` while the originating EUD's own logs show different values — a divergence only visible by correlating endpoint and server views.

## Detection (conceptual)
Detection is **mostly configuration- and transport-layer**, which makes the passive-read case tractable: you do not need to catch the listener, only to prove a cleartext CoT channel exists and that EUDs use it. Two complementary layers:

1. **Config-state / FIM (T7 — mission/config/package change):** treat any enabled non-TLS CoT input as a standing finding. Parse `CoreConfig.xml` (and equivalents) on a schedule and on change; alert when an `<input>` lacks TLS or sets `auth="anonymous"`. This fires even with zero traffic.
2. **Transport fingerprinting (T9 — network/transport fingerprint):** on the wire, flag (a) readable CoT XML or `0xbf` framing on cleartext, (b) any EUD-to-CoT-port flow that lacks a TLS handshake, and (c) connections to CoT ports other than 8089. JA3/JA3S is moot here because there is no TLS — *absence* of the handshake is itself the signal.

```pseudocode
# Layer 1: config-state — runs on CoreConfig.xml change / on schedule
for input in parse_inputs(CoreConfig.xml):
    if input.protocol in {tcp, udp} and not input.tls_enabled:
        alert("plaintext CoT listener enabled",
              port=input.port, auth=input.auth, sev=HIGH)
    if input.auth == "anonymous":
        alert("anonymous CoT input — no cert binding", port=input.port)

# Layer 2: transport — per flow to any CoT-class port (NetFlow/Zeek + DPI)
for flow in flows_to_cot_ports(window):
    saw_tls = exists_ssl_record(flow)        # Zeek ssl.log join on conn uid
    saw_cleartext_cot = dpi_match(flow, /<event[ >]/) or dpi_magic(flow, 0xbf_no_tls)
    if saw_cleartext_cot or (flow.has_appdata and not saw_tls):
        alert("cleartext CoT on the wire", flow=flow.id, sev=HIGH)
    if flow.dst_port != 8089 and flow.src in known_eud_set and not saw_tls:
        alert("EUD on non-TLS CoT port", eud=flow.src, port=flow.dst_port)

# Optional layer 3: tamper corroboration — reuse kinematic check (T2)
#   per uid, great-circle dist/dt vs per-type max speed; affiliation-char
#   flips on a stable uid (T5). On-path tamper surfaces as the SAME
#   physics/affiliation anomalies an injector would, just earlier in the path.
#   NOTE: layer 3 only catches tamper that VIOLATES physics/affiliation
#   continuity (a teleporting shift, or an f<->h flip on a stable uid);
#   single-field, physics-consistent edits will NOT trip it, so layers 1-2
#   (proving the channel is cleartext) remain primary.
```
The passive-read variant has **no application-layer trace** (the attacker never connects to the server), so detection of *interception itself* leans on (a) proving the channel is cleartext and reachable, and (b) L2 indicators of an on-path position. Active tamper additionally trips the cross-cutting kinematic (T2) and type/affiliation (T5) detections downstream — but only where the edit violates physics/affiliation continuity; physics-consistent single-field edits leave layers 1-2 as the primary signal.

**Confounders / false positives:** legitimate lab/test inputs, loopback or container-internal CoT, vendor bridges/gateways that intentionally relay plaintext on a trusted host, multicast mesh SA (UDP 239.2.3.1:6969) which is *expected* to be unauthenticated cleartext, and benign ARP churn from DHCP lease turnover or roaming Wi-Fi. Scope wire rules to segments where EUD↔server traffic should be TLS-only, and whitelist known internal relays.

## Mitigations / hardening
- **Disable every non-TLS CoT input.** Standardize on the mTLS streaming input (8089) with per-EUD client certs; remove anonymous/plaintext `<input>` blocks from `CoreConfig.xml` in all but isolated lab benches.
- **Enforce mTLS end to end** and reject CoT that did not arrive over an authenticated TLS session; do not "fall back" to cleartext on connection error.
- **Segment and encrypt the transport layer** for any unavoidable legacy plaintext (dedicated VLAN, WPA2/3-Enterprise Wi-Fi, IPsec/WireGuard tunnel) so on-path read/tamper is infeasible.
- **Provision clients via signed data packages** that hard-pin the TLS port and truststore, so manual onboarding cannot silently land on cleartext.
- **FIM `CoreConfig.xml`** and alert on any input edit; monitor `takserver-messaging.log` for connections on unexpected ports/sources.
- **L2 hygiene:** dynamic ARP inspection, DHCP snooping, 802.1X, and rogue-AP detection to deny the on-path position in the first place.

## Notes & open questions
- The interception primitive is the inverse of the binding problem central to this catalog: with no mTLS there is **no cert ↔ callsign/UID/group binding** (T1) to verify, because there is no cert at all — the channel fails closed only if cleartext is simply absent.
- Relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (in-transit CoT tamper / last-write-wins position overwrite — the active half of this technique). Relates to T2 (kinematic plausibility), T5 (type/affiliation/emergency anomalies), T7 (config/FIM), and T9 (transport fingerprinting).
- Open question: can passive *interception* (read-only, no server connection) ever be detected purely from server-side telemetry? Almost certainly not — it is fundamentally a network/RF and config-posture detection. This argues for treating "cleartext input enabled" as the actionable finding rather than waiting for evidence of a listener.
- Open problem (T3 [OPEN]): injection-cleanliness / GNSS-jitter analysis of tampered-in-transit PLI is unstudied for CoT; whether in-path edits leave a statistically distinguishable signature versus genuine jittered PLI remains open.
