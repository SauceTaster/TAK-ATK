# Threat Model — Assume-Breach for TAK

TAK-ATK starts where most TAK security writing stops: **the adversary already
has a foothold.** We do not focus on *how* they got in (phishing an operator,
stealing an enrolled device, cracking a weak enrollment password, exploiting a
server CVE, an insider). We assume access is achieved and ask:

> Given a foothold, **what can an adversary do to the Common Operating Picture
> (COP) and the people who trust it — and how would a defender notice?**

This is the same lens as MITRE ATT&CK's post-exploitation tactics, narrowed to
the TAK ecosystem.

## What we are protecting

The asset is **trust in the shared picture**. A TAK deployment's value is that
everyone — soldiers, SWAT, search-and-rescue, event security, wildfire crews —
sees the *same* map and believes the icons on it. The high-value targets are
therefore:

1. **Integrity of the COP** — are the tracks, markers, and chat real?
2. **Availability of the COP** — can people rely on it being there and current?
3. **Confidentiality of operations** — who/what is where, and intent.
4. **Trust relationships** — certificates, federation peers, missions, feeds.

## Adversary positions (vantage points)

Techniques in this repo are tagged with the **minimum vantage point** they
require. From least to most privileged:

| Position | Description | Typical access gained via |
|---|---|---|
| **P0 — On-path / RF** | Can observe or inject on the transport without TAK credentials. Mostly relevant to mesh/UDP SA and unencrypted feeds; TLS streams resist this. | Mesh/Multicast SA network, unencrypted feed, MITM of a misconfigured client |
| **P1 — Authenticated client** | Holds a valid client certificate / account and can connect to the server's streaming port like any operator. **This is the primary position for this repo.** | Stolen/cloned device, leaked enrollment creds, malicious insider, extracted client cert |
| **P2 — Privileged client / mission owner** | An authenticated principal with elevated rights — mission owner, group with broad ACLs, data-sync write. | Same as P1 plus role, or ACL misconfiguration |
| **P3 — Server foothold** | Code execution or admin on the TAK Server host or its database/config. | Server CVE, exposed admin, supply chain, cloud misconfig |
| **P4 — Rogue federate** | Controls a server that is (or becomes) a federation peer of the target, and can push SA across the trust boundary. | Compromised partner server, malicious federation onboarding |

Most "mess with the picture" techniques only need **P1**, which is precisely why
they are dangerous and under-studied: a single stolen certificate turns into
arbitrary influence over the shared map, because **CoT messages are trusted on
the basis of the TLS session, not authenticated per-message against the asserted
identity.** See [`docs/COT-PRIMER.md`](COT-PRIMER.md) for the protocol detail
that makes this true.

## Core trust assumptions an attacker abuses

1. **Content is trusted because the channel is authenticated.** A client cert
   authenticates the *connection*. The server (in default/common configs) then
   relays the client's CoT to other clients largely as-is. The `uid`, `callsign`,
   affiliation, and position inside the message are **asserted by the sender**,
   not independently verified.
2. **Identity is soft.** A device's `uid` and `callsign` are self-declared and
   can be set to impersonate another operator; binding between the client
   certificate and the asserted identity is often weak or absent.
3. **Freshness is sender-controlled.** `time`/`start`/`stale` are set by the
   sender, enabling both stale-replay and forced premature expiry of others'
   markers.
4. **Federation propagates belief.** SA crossing a federation boundary inherits
   the trust of the peer relationship, so a lie injected at P1 on one server can
   become "ground truth" on another.
5. **The human in the loop trusts the icon.** The ultimate target is cognitive:
   an operator acts on what the map shows. Deception techniques exploit the
   human, not just the protocol.

## Detection vantage points (where defenders watch)

Each technique is paired with detection ideas anchored to one or more of these:

- **On the wire** — the CoT stream itself (port `8089`, TLS; TAK protocol
  protobuf or legacy XML). Network sensors / a tapped relay can parse CoT and
  reason about rate, kinematics, type, and identity.
- **Server telemetry** — TAK Server logs, audit events, REST/Marti API access
  logs, federation logs, certificate issuance, mission/data-sync change events,
  metrics.
- **State / cross-source** — comparing the COP against independent ground truth
  (other sensors, known unit rosters, physics) to flag the implausible.
- **Client-side** — anomalies an individual client could surface (two devices
  claiming one callsign, impossible self-jumps).

## What this model deliberately excludes

- **Initial access** itself (covered well elsewhere; we assume it).
- **Generic host/network compromise** that isn't TAK-specific.
- **Operationally classified TTPs.** Civilian scope only — see
  [`docs/ETHICS-AND-AUTHORIZATION.md`](ETHICS-AND-AUTHORIZATION.md).
