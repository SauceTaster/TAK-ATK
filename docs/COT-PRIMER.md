# CoT & TAK Primer — the protocol detail that makes misuse possible (and detectable)

This primer covers only what you need to understand the technique catalog: the
Cursor-on-Target (CoT) message, how TAK moves it, and — the crux — **why a
client that is authenticated to the transport can still lie about everything
inside the message.** Everything here is from public sources (see
[`PRIOR-ART.md`](PRIOR-ART.md)).

## Cursor on Target (CoT)

CoT is the lingua franca of the TAK ecosystem: a small XML (or, in TAK Protocol
v1, Protobuf) event describing *what is where, when, and according to whom*.

```xml
<event version="2.0"
       uid="ANDROID-deadbeef00"          <!-- sender-chosen identifier -->
       type="a-f-G-U-C"                   <!-- friendly ground unit, combat -->
       how="m-g"                          <!-- machine/GPS-derived -->
       time="2026-06-20T12:00:00Z"
       start="2026-06-20T12:00:00Z"
       stale="2026-06-20T12:05:00Z">      <!-- expiry -->
  <point lat="12.3456" lon="-98.7654" hae="100.0" ce="9.0" le="9.0"/>
  <detail>
    <contact callsign="LAB-ALPHA" endpoint="*:-1:stcp"/>
    <__group name="Cyan" role="Team Member"/>
    <takv device="Pixel" platform="ATAK-CIV" version="5.x"/>
    <track course="90.0" speed="1.5"/>
    <status battery="87"/>
  </detail>
</event>
```

Key fields for this project:

| Field | Meaning | Why it matters to misuse |
|---|---|---|
| `uid` | Globally-unique name, **chosen by the sender**. No registry. | Set it to a victim's `uid` and your event **overwrites** theirs (last-write-wins by timestamp). |
| `type` | MIL-STD-2525-style affiliation/dimension code. | The 3rd char is **affiliation**: `f`=friend `h`=hostile `n`=neutral `u`=unknown `p`=pending `s`=suspect. The 5th is **dimension**: `G`=ground `A`=air `S`=sea-surface `U`=subsurface `P`=space. Flip `f`↔`h` to relabel a unit. |
| `point` | `lat/lon/hae` (height above ellipsoid) + `ce/le` (circular/linear error). | Put a unit anywhere. Inflate `ce/le` to make an implausible jump look "uncertain." |
| `time/start/stale` | Generation, validity start, expiry. **Sender-set.** | `stale ≤ time` force-removes a marker; `stale` far in the future pins a ghost on the map. |
| `how` | Provenance: `m-*` machine/GPS, `h-*` human-entered. | A `h-e` (human entered) "GPS" fix from a role that should be machine-sourced is suspicious. |
| `detail` | Free-form child elements. **Validated "lax"** (unknown content passes). | Carries `contact/callsign`, `__group`, `__chat`, `remarks`, `link`, `track`, `takv`. The lax validation is an injection/DoS seam. |

### Semantically loud type codes

| Type | Meaning |
|---|---|
| `b-a-o-tbl` | 911 emergency |
| `b-a-o-opn` | Troops-in-contact / "in contact" |
| `b-a-o-pan` | Pan-pan / ring-the-bell |
| `b-a-o-can` | Cancel emergency |
| `b-a-g` | Geofence breach alert |
| `b-t-f` | GeoChat message |
| `t-x-d-d` | **Delete** event (carries `<link uid="<target>" relation="p-p"/>`) |
| `u-d-*` / `r-*` | User drawings / range-and-bearing & zones |

## How TAK moves CoT

| Channel | Transport | Auth | Notes |
|---|---|---|---|
| **Streaming (server)** | TCP/TLS **8089** | **mutual TLS** (X.509 client cert) | The normal EUD↔TAK-Server path. Cert authenticates the **connection**. |
| **Marti REST API** | HTTP **8080** / HTTPS **8443** | 8080 frequently **unauthenticated**; 8443 verifies cert | EUD roster, data packages, missions, video feeds. |
| **Cert signing** | HTTPS **8446** | Basic auth | `POST /Marti/api/tls/signClient[/v2]` issues client certs. |
| **Federation** | TCP/TLS **9000/9001/9100-9103** | CA / federate trust (`fed-truststore.jks`) | Server-to-server SA sharing across orgs. |
| **Mesh SA** | UDP multicast **239.2.3.1:6969** | **none** | Off-grid peer SA. TAK Protocol v1 Protobuf framed with magic `0xbf` (`0xbf 0x01 0xbf`). |

TAK Protocol v1 wire framing: mesh = `0xbf 0x01 0xbf <protobuf>`; stream =
`0xbf <varint length> <protobuf>`. The Protobuf `TakMessage` carries **the same
unauthenticated `cotEvent` identity fields** as the XML — choosing Protobuf over
XML changes the bytes, not the trust model.

## The trust gap — the thesis of this repo

> **TLS authenticates the *pipe*. CoT never authenticates the *payload*.**

When an EUD connects on 8089, mutual TLS proves the client holds a certificate
the server trusts. From that point, the server relays the client's CoT to other
clients **largely as-is**. Critically:

1. **`uid`, `callsign`, `type` (affiliation), `__group`, and `point` are all
   asserted by the sender** and are **not** cryptographically bound, per message,
   to the certificate identity. TAK Server binds the cert CN to *channel/group
   membership*; it does **not** verify that the `uid` or `callsign` inside an
   event belongs to that cert.
2. **Last-write-wins by `uid`.** Any client may emit an event with someone
   else's `uid`; the newest timestamp wins for everyone.
3. **Deletes and stale times are honored without an ownership check.** A
   `t-x-d-d` referencing any `uid`, or a `stale ≤ time` republish, removes that
   item from every map.
4. **Federation collapses attribution.** SA crossing a federation boundary is
   trusted at CA/federate granularity; the originating EUD identity is stripped,
   so a lie injected on one server becomes "ground truth" on a peer.

Consequently, **a single compromised or stolen client certificate yields
arbitrary influence over the shared picture** — ghost units, impersonation,
forced deletion, false emergencies, affiliation flips — all in
perfectly schema-valid traffic the server has no protocol reason to reject.

(Aggravating the precondition: `pytak` requires the client private key as an
**unencrypted** PEM, and ATAK enrollment packages commonly ship a `.p12` with
the well-known default password `atakatak` — so cert theft from a compromised
host is cheap. See [`TAK-PRV-003`](../techniques/TAK-PRV-003-rogue-server-truststore-mitm/) and the persistence techniques.)

## Why this is good news for defenders

Because the lie is *structured*, it is **observable**. The detection thesis,
developed in [`DETECTION-THEMES.md`](DETECTION-THEMES.md), is to put a sensor
where CoT is visible (the server tap, the broker, or a Zeek/Spicy parser) and
**close the gap the protocol leaves open**: re-bind each event to the cert
session that carried it, and reason about kinematics, rate, type transitions,
provenance, and freshness that a sender cannot fake without leaving a trace.

## Data packages, GeoChat, missions (1-paragraph each)

- **Data/Mission packages** are ZIPs with a `MANIFEST.xml`. Flags like
  `onReceiveImport=true` / `onReceiveDelete=true` make a package auto-apply on
  receipt — a propagation primitive (see [`TAK-PER-002`](../techniques/TAK-PER-002-malicious-datapackage-push/)). Packages are **unsigned**.
- **GeoChat** is CoT (`b-t-f`) with a `__chat` detail (`senderCallsign`,
  `chatgrp`, message `id`) and optional `marti/dest` for targeted delivery.
  `senderCallsign` is sender-set — impersonation is trivial (see
  [`TAK-DEC-002`](../techniques/TAK-DEC-002-geochat-impersonation/)).
- **Missions / Data Sync** (Marti) are shared, subscribable collections of CoT +
  files. Mission ownership is scoped by cert role; an admin cert is unrestricted
  (see [`TAK-COL-002`](../techniques/TAK-COL-002-mission-bulk-exfiltration/)).
