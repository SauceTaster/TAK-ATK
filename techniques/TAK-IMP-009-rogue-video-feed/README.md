---
id: TAK-IMP-009
title: Rogue Video Feed
tactic: Deception / Impact
status: theoretical
coverage: attack-only
position: P2
components: [tak-server, marti-api, video-feed-catalog, atak-civ, wintak-civ, itak]
civ_tooling: true
tooling: [curl, atak-civ, wintak-civ, vlc-rtsp, ffmpeg]
detectability: low
references:
  - "[OpenTAKServer security/Marti docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[Security of ADS-B (Strohmeier et al.)](https://arxiv.org/abs/1307.3664)"
---

# TAK-IMP-009 — Rogue Video Feed

## Summary
An operator who taps a camera icon on the COP and expects to see a known ISR/RTSP stream is instead shown attacker-chosen video — a looped "all clear" scene, a blank frame, or content that drives a bad tactical decision. The TAK video catalog (Video Connection Manager, exposed via `Marti/api/video` / `Marti/vcm`) accepts a feed entry whose stream URL is **sender-asserted** and not bound to any real camera; an authenticated client can register a feed that points at attacker infrastructure (deception / collection) or submit a malformed entry that breaks serialization of the whole feed list (catalog DoS). Because every subscriber pulls the catalog from the server, one bad write reaches every operator who opens the video panel.

## Preconditions / Required access
- Valid enrolled client cert with permission to write the video catalog (**P2**). On many civilian deployments the Marti video endpoints are not role-gated beyond "is the connection authenticated," so any enrolled client (P1) may suffice; we list P2 because the impact is server-/mission-wide and some configs restrict catalog writes to a manager role.
- Reachability of the Marti REST surface: HTTP **8080** (frequently unauthenticated on civilian/test stacks) or HTTPS **8443** with a client cert.
- For the deception variant: attacker-controlled reachable RTSP/RTMP/HLS endpoint (any host the operator's client can reach). For the DoS variant: no extra infrastructure — only a crafted request body.

## Attack
The video catalog is a server-side store of feed descriptors (alias, protocol, address, port, path, optionally a UID and a feed network/multicast group). Clients `POST` descriptors to register feeds and `GET` the catalog to populate the operator's video chooser. The abused **trust assumption**: the catalog treats the descriptor's *address/port/path* as authoritative and never verifies that the URL corresponds to a real, authorized camera, that the writer "owns" that feed UID, or that the fields are within sane bounds. The descriptor is data, not a capability — exactly the same last-write-wins / sender-asserted weakness seen with CoT `uid` (relates to TAK-IMP, kinematic and identity-spoofing family).

Two effects from the same primitive:

1. **Repoint / impersonate (deception & collection).** Register a feed whose `alias` matches an operator's expectation (e.g. `LAB-ALPHA-NORTHCAM`) but whose `address` is attacker-controlled. If the catalog keys on alias/UID, reusing an existing feed's UID overwrites the legitimate descriptor in place, so the next pull silently redirects viewers. The attacker serves a looped/old/blank stream (deception) and/or simply logs which clients connect and from where (collection — every viewer reveals its source IP and pull timing to the rogue endpoint).
2. **Malformed entry / catalog DoS.** Submit a descriptor with sentinel-invalid fields — `port=-1`, null/empty `address`, absurd timeouts, illegal characters in `path`, or a malformed protocol token. If the server stores it without strict validation, the *next* attempt to serialize the full feed list (XML/JSON) for any client can throw, so **all** operators lose the video catalog, not just the one bad feed.

### Illustrative artifact (lab-only, fabricated)
Deception variant — repoint a feed alias to attacker infrastructure (fake values only):

```http
POST /Marti/api/video HTTP/1.1
Host: lab-takserver.invalid:8443
Content-Type: application/xml
Content-Length: ...

<videoConnections>
  <feed>
    <uid>GHOST-1138</uid>
    <alias>LAB-ALPHA-NORTHCAM</alias>
    <protocol>rtsp</protocol>
    <address>198.51.100.66</address>   <!-- attacker host (TEST-NET-2) -->
    <port>8554</port>
    <path>/loop/allclear</path>
    <roverPort>-1</roverPort>
    <active>true</active>
  </feed>
</videoConnections>
```

DoS variant — sentinel-invalid fields intended to break list serialization:

```http
POST /Marti/api/video HTTP/1.1
Host: lab-takserver.invalid:8443
Content-Type: application/xml

<videoConnections>
  <feed>
    <uid>ANDROID-deadbeef</uid>
    <alias></alias>
    <protocol>&#x0;rtp</protocol>
    <address></address>
    <port>-1</port>
    <path>../../../%00</path>
    <networkTimeout>-99999</networkTimeout>
  </feed>
</videoConnections>
```

(No runnable exploit is provided; lab PoCs live elsewhere in the repo.)

## Observable artifacts
Even though detection here is an open exercise, the signals a defender *could* mine are concrete:

- **On the wire / API telemetry (`takserver-api.log`):** `POST` / `PUT` / `DELETE` to `Marti/api/video` or `Marti/vcm`, tagged with the TLS cert **CN** of the writer, source IP, and timestamp. Catalog writes are normally rare and come from a small set of CNs (a mission manager, a fixed gateway), so a write from any other CN is conspicuous.
- **Descriptor content:** feed `address` outside the known camera subnet(s) / asset inventory; public-routable or cloud IPs where only on-prem cameras exist; `protocol`/`port` combinations that don't match the site's camera fleet; an `alias` that collides with an existing feed but a *different* `address` (the repoint tell); reuse of an existing feed `uid` by a new CN (ownership flip).
- **Sentinel-invalid fields:** `port=-1` or out of `1..65535`, empty/null `address`, negative timeouts, control characters or path-traversal tokens in `path`/`alias`. These are both DoS payload markers and cheap schema-validation triggers.
- **Serialization failures:** stack traces / 500s in `takserver-api.log` when a client `GET`s the catalog, or client-side reports that the video panel is empty/erroring for everyone — the downstream symptom of a poisoned list entry.
- **Cross-source:** the rogue RTSP endpoint sees inbound pulls from many ATAK/WinTAK clients at once (fan-out from a single catalog edit); netflow/egress logs show operator clients connecting to an address not in the camera VLAN.
- **Anti-forensics adjacency:** if `marti_data_access_audit_log` is silently disabled (see cross-cutting theme), catalog writes may not be recorded at all — absence of expected audit lines is itself a signal.

## Detection (conceptual)
**Detection: open problem — left as an exercise; candidate signals above.** Coverage for this technique is *attack-only* because robust detection is **deployment-specific**: it requires a per-site allowlist of legitimate camera address ranges, the catalog write-path schema/version actually in use (TAK Server vs OpenTAKServer vs FreeTAKServer differ), and a model of *who* is supposed to manage feeds. None of that ships in the box, and the freely-registerable civilian stacks vary in whether they even authorize video writes or audit them.

Why it is hard: (a) there is no canonical "camera registry" to diff a new feed against, so "outside known camera ranges" is undefined until an operator curates it; (b) legitimate feeds *do* legitimately change (a camera is relocated, a temporary drone RTSP is added), so address novelty alone is noisy; (c) the descriptor carries no provenance binding the writer's cert to the asserted feed UID, so the **T1** (cert/identity binding) theme has nothing to anchor to without an external inventory; (d) the DoS variant may only manifest as a generic 500 indistinguishable from an unrelated server fault.

A defender willing to supply that deployment context could sketch (themes: **T4** rate/volume, **T5** type/affiliation/emergency analog, **T7** mission/config/package change, **T1** cert/identity binding):

```text
# pseudocode — requires site-provided CAMERA_NETS and FEED_OWNER_CNS
on api_event e where e.path in {"/Marti/api/video", "/Marti/vcm"}
                  and e.method in {"POST","PUT","DELETE"}:
    cn = e.tls.cert.cn
    feed = parse_descriptor(e.body)

    # 1. unexpected writer
    if cn not in FEED_OWNER_CNS:
        alert("video-catalog write by non-manager cert", cn, feed.alias)

    # 2. sentinel-invalid fields (DoS payload markers)
    if feed.port not in 1..65535 or empty(feed.address)
       or has_control_chars(feed.path) or feed.timeout < 0:
        alert("malformed video feed descriptor", cn, feed)

    # 3. address outside known camera space
    if ip_of(feed.address) not in CAMERA_NETS:
        alert("feed points outside camera ranges", cn, feed.address)

    # 4. repoint / ownership flip on an existing alias|uid
    prev = catalog_prior(feed.uid or feed.alias)
    if prev and prev.address != feed.address:
        alert("existing feed repointed", feed.alias, prev.address, feed.address)
    if prev and prev.owner_cn != cn:
        alert("feed uid/alias claimed by new cert", feed.uid, prev.owner_cn, cn)

# 5. catalog-health canary
on api_response r where r.path matches "/Marti/api/video" and r.status >= 500:
    alert("video catalog serialization failure — possible poisoned entry")
```

**Confounders / false positives:** legitimate camera moves/additions and temporary drone feeds change addresses; a newly authorized operator may write feeds before being added to `FEED_OWNER_CNS`; multi-homed cameras or NAT can place a real feed outside a naively-defined `CAMERA_NETS`; unrelated server faults can trip the 500 canary; sites without an audit log or asset inventory cannot run any of this.

## Mitigations / hardening
- **Authorize the write path.** Gate `Marti/api/video` / `Marti/vcm` writes to a dedicated manager role; never expose Marti on cleartext **8080** to clients; require mutual-TLS on **8443**.
- **Validate descriptors server-side.** Enforce `port ∈ 1..65535`, non-empty well-formed `address`, allowed protocol set, sane timeouts, and reject control characters / traversal tokens in `alias`/`path` *before* persisting — this kills the serialization-DoS variant.
- **Allowlist feed destinations.** Constrain `address` to the camera VLAN(s) / approved CIDRs; deny public-routable targets unless explicitly registered.
- **Bind feed ownership.** Record the writer CN with each feed and refuse silent overwrite of an existing `uid`/`alias` by a different CN (or require manager confirmation).
- **Curate an asset inventory.** Maintain `CAMERA_NETS` and a canonical camera registry so "outside known ranges" becomes computable — this is the precondition that converts this technique from attack-only toward detectable.
- **Keep `marti_data_access_audit_log` enabled and FIM it;** alert on it being disabled.
- **Client-side discipline:** train operators to treat an unexpectedly changed video source (looping, stale, wrong scene) as a possible spoof, not a camera glitch.

## Notes & open questions
- Same sender-asserted / last-write-wins root cause as CoT identity and position spoofing — relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID hijack / position overwrite) and the broader impersonation family; the trust gap is "descriptor data is mistaken for an authorization."
- The deception payoff overlaps with the ADS-B/sensor-spoofing literature (Strohmeier et al.): a believable but false sensor picture is more dangerous than an obviously broken one — favor detection cues that catch *plausible* repoints, not just malformed ones.
- Open: is there a per-feed liveness/fingerprint (codec, resolution, stream banner, TLS cert of the RTSP endpoint) that could be baselined per camera so a repoint to attacker infra is caught by *content* drift rather than by address allowlist? Unstudied for TAK video — candidate follow-on.
- Open: cross-correlate fan-out — a single catalog edit followed by many simultaneous client pulls to a novel address is a strong signal independent of any inventory; worth prototyping against `takserver-api.log` + netflow.
