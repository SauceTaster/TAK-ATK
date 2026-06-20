---
id: TAK-DIS-002
title: Exposed Server Datapackage Discovery
tactic: Reconnaissance / Discovery
status: observed
coverage: both
position: P0
components: [TAK Server, OpenTAKServer, FreeTAKServer, Marti, data-packages]
civ_tooling: true
tooling: [Shodan, curl, browser, OpenTakRouter]
detectability: medium
references:
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[FreeTAKServer CVE-2022-25506..25512 cluster (prior art)](../../docs/PRIOR-ART.md)"
  - "[FreeTAKServer issue #293 (path traversal -> RCE)](https://github.com/FreeTAKTeam/FreeTakServer/issues/293)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
---

# TAK-DIS-002 — Exposed Server Datapackage Discovery

## Summary
Before touching the COP, an external adversary with no enrolled credential can enumerate the operational picture by finding internet-reachable TAK infrastructure and pulling whatever the server hands out without authentication. The high-value loot is the Marti data-package store: mission ZIPs that bundle the enrollment package, server certs, map overlays, geofences, named POIs, and `manifest.xml` describing the deployment. A single unauthenticated download can yield the callsign roster, group structure, and the materials needed to enroll as a "legitimate" client — converting a P0 outsider into a P1 insider for every other technique in this catalog.

## Preconditions / Required access
- **Threat-model position P0** (on-path / open-internet outsider). No client cert, no account, no role.
- The target must expose a management or data-distribution port to the internet: Marti HTTP 8080 (frequently unauthenticated), HTTPS 8443, cert-signing 8446, or the CoT stream 8089. OpenTakRouter / OpenTAKServer web UIs and FreeTAKServer's REST/UI ports widen the surface further.
- Exploitation of stored packages requires only that the operator left data-package RBAC at defaults or hosted packages on an anonymous-readable endpoint — a common misconfiguration on hobbyist and small-team deployments.

## Attack
The mechanism abuses the **trust assumption that network reachability implies authorization**. The CoT stream on 8089 is mutual-TLS, but the *Marti REST data-distribution plane* is a separate HTTP(S) service whose package-listing and package-download endpoints are, in many builds and configurations, reachable without a client cert or with anonymous read enabled. The adversary never needs to speak CoT or present a certificate to harvest the package store.

The workflow is pure reconnaissance + retrieval:

1. **Fingerprint** exposed hosts with a search engine like Shodan using TAK-characteristic banners: the TAK Server / Tomcat HTTPS response on 8443, the cert-signing service on 8446, FreeTAKServer's UI strings, or OpenTAKServer's web banner. Open 8089 with a TAK-style TLS handshake is itself a strong tell. Conduct external surface-discovery (including Shodan banner fingerprinting) ONLY against IP ranges you own or are explicitly authorized to assess (see [docs/ETHICS-AND-AUTHORIZATION.md](../../docs/ETHICS-AND-AUTHORIZATION.md)).
2. **Probe the Marti data-package API** for a package index, then **download** each package and its manifest. Packages frequently include `manifest.xml`, `preferences/*.pref` (enrollment + server URL/port), trust/CA material, and the operational overlays/POIs.
3. **Mine the contents** offline: extract callsigns, `__group` names/roles, durable geofence/zone shapes (`u-d-*` / `r-*`), named POIs, and — worst case — enrollment data that bootstraps a real client identity for [TAK-DEC-001](../TAK-DEC-001-callsign-uid-impersonation/) (callsign/UID/group impersonation) and [TAK-PER-001](../TAK-PER-001-rogue-cert-issuance/) (rogue client-certificate issuance) and other P1 techniques.

On FreeTAKServer specifically, the surface is compounded by published vulnerabilities: the CVE-2022-25506..25512 cluster and the path-traversal-to-RCE in issue #293 mean an exposed instance is not merely readable but potentially fully compromisable, turning a P0 discovery into a P3 server foothold.

### Illustrative artifact (lab-only, fabricated)
Unauthenticated Marti data-package enumeration and pull against a fabricated lab host:

```http
GET /Marti/sync/search?keywords=missionpackage HTTP/1.1
Host: lab-tak.invalid:8443

HTTP/1.1 200 OK
Content-Type: application/json
{ "resultCount": 2, "results": [
  { "UID": "GHOST-1138", "Name": "LAB-ALPHA-deployment.zip", "Hash": "deadbeef",
    "SubmissionUser": "LAB-ALPHA", "Keywords": ["missionpackage"] },
  { "UID": "ANDROID-deadbeef", "Name": "overlays-and-poi.zip", "Hash": "feedface" } ] }
```

```http
GET /Marti/sync/content?hash=deadbeef HTTP/1.1
Host: lab-tak.invalid:8443
# -> 200 OK, application/zip : contains manifest.xml, preferences.pref (server 0.0/0.0),
#    durable geofence/zone shapes (u-d-* / r-*), and POIs at 12.3456 / -98.7654
```

The downloaded `manifest.xml` (fabricated) leaks group and enrollment context with no credential ever presented:

```xml
<MissionPackageManifest version="2">
  <Configuration>
    <Parameter name="uid" value="GHOST-1138"/>
    <Parameter name="name" value="LAB-ALPHA-deployment"/>
  </Configuration>
  <Contents>
    <Content zipEntry="preferences.pref"/>
    <Content zipEntry="caCert.p12"/>
  </Contents>
</MissionPackageManifest>
```

## Observable artifacts
Discovery is loud at the network edge even when it is silent inside the COP — fill all three layers:

- **On the wire / edge:** inbound TLS to 8089/8443/8446 and HTTP to 8080 from IPs that have never enrolled or never carried a valid client cert. Repeated `GET /Marti/sync/search` and `/Marti/sync/content` requests from a single external source. TLS handshakes on 8089 that fail client-cert verification (no cert offered) yet still complete a server-hello — a scanner fingerprinting the port. JA3/JA3S of `curl`, headless scanners, or `python-requests` rather than a genuine ATAK/iTAK/WinTAK client (T9 — network/transport fingerprinting).
- **Server telemetry:** `takserver-api.log` entries for Marti sync/search/content endpoints with anonymous or unfamiliar principals; bursty package-download counts; 401/403 spikes followed by a 200 (auth bypass / anonymous-read hit). The `marti_data_access_audit_log` is the canonical record of *who pulled which package* — its absence or an admin having silently disabled it is itself an anti-forensics signal. RabbitMQ/broker metrics may show no corresponding CoT activity, isolating this as pure read recon (T4 — rate/volume anomalies, read/write asymmetry).
- **Cross-source:** external attack-surface monitoring (Shodan/Censys watch on your own ASN/IP space) showing 8080/8443/8446/8089 newly internet-reachable; a download whose source IP later appears as the source of a *new* cert-signing request on 8446 (discovery → enrollment pivot).

## Detection (conceptual)
Detection couples **external attack-surface monitoring** with **anonymous-read auditing on the Marti data plane**. Two complementary detectors:

1. **Surface watch:** continuously confirm which TAK ports are reachable from the public internet and alert on any newly-exposed management/data port (8080/8443/8446/8089). A management port reachable from outside the enrollment network is, by policy, an incident regardless of who connects.
2. **Pull anomaly:** join each Marti data-package download to its requesting principal and source IP. Alert when a package is fetched by an unenrolled/anonymous principal, from an IP outside the known-client set, or at a volume inconsistent with normal client refresh (T4 — rate/volume anomalies; the read/write asymmetry distinguishes recon from operations).

```
on each marti_data_access / api_log entry E:
    if E.endpoint in {sync.search, sync.content, sync.missionupload}:
        principal = E.client_cert_cn or "ANONYMOUS"
        if principal == "ANONYMOUS" or principal not in enrolled_cns:
            alert("unauth data-package access", E.src_ip, E.package_uid)
        if E.src_ip not in known_client_ips:
            score += 2
        downloads[E.src_ip].append(E.ts)
        if rate(downloads[E.src_ip], window=5m) > baseline_p99:
            alert("bulk package enumeration", E.src_ip)

on surface_scan result S:   # external view of own IP space
    for port in {8080, 8443, 8446, 8089}:
        if S.reachable(port) and port not in approved_exposed_ports:
            alert("management/data port internet-exposed", S.host, port)

also: if marti_data_access_audit_log transitions enabled -> disabled:
        alert("audit log disabled — possible anti-forensics")
```

**Confounders / false positives:** legitimate field clients re-fetch data packages over cellular/VPN egress whose IPs rotate and may look "unknown"; CDN/health-check probes and security scanners you run yourself hit the same endpoints; a deliberately-public community server legitimately serves anonymous packages, so baseline must encode intended exposure per deployment. Tune `known_client_ips` against real egress ranges before enabling the IP-novelty rule.

## Mitigations / hardening
- **Do not expose management/data ports to the internet.** Front 8443/8446/8080 with VPN, mTLS-enforcing reverse proxy, or IP allowlisting; never leave 8080 (cleartext, often unauthenticated) reachable. Only 8089 should face clients, and only with mutual-TLS strictly enforced.
- **Enforce data-package RBAC.** Require an authenticated, group-scoped principal for every `/Marti/sync/*` read and write; disable anonymous read. Scope mission packages to the groups that need them.
- **Patch and inventory** — keep FreeTAKServer/OpenTAKServer/TAK Server current; the FreeTAKServer CVE cluster and issue #293 path-traversal RCE turn an exposed instance into a full server compromise.
- **Treat enrollment material as secrets:** don't ship CA/trust material or `preferences.pref` with live server URLs in broadly-readable packages.
- **Run continuous external attack-surface monitoring** of your own IP space and **keep `marti_data_access_audit_log` enabled and shipped to the SIEM**; alert on its being disabled.

## Notes & open questions
- This is the recon precursor that *manufactures* P1 access: harvested enrollment material feeds [TAK-DEC-001](../TAK-DEC-001-callsign-uid-impersonation/) (callsign/UID/group impersonation) and [TAK-PER-001](../TAK-PER-001-rogue-cert-issuance/) (rogue client-certificate issuance), and any technique requiring a "legitimate" client. Relates to federation-provenance (T6) and mission/config change-detection (T7) themes once the adversary pivots inward.
- Open question: distinguishing a benign community/public server (intended anonymous packages) from an accidentally-exposed private deployment is policy-dependent and cannot be inferred from traffic alone — it requires a per-deployment "intended exposure" declaration the detector can compare against.
- Open question: passive JA3/JA3S fingerprinting of scanners vs. genuine TAK clients on 8089 is promising but, like injection-cleanliness for CoT, under-studied for this protocol stack.
