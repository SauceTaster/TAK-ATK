---
id: TAK-DIS-001
title: Unauthenticated Marti Enumeration
tactic: Reconnaissance / Discovery
status: observed
coverage: both
position: P0
components:
  - Marti REST API
  - TAK Server (HTTP 8080)
  - CoT stream (subscriber roster)
  - Video feeds
civ_tooling: true
tooling:
  - curl
  - any HTTP client
  - nmap
detectability: high
references:
  - "[OpenTAKServer security/Marti docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
---

# TAK-DIS-001 — Unauthenticated Marti Enumeration

## Summary
Before touching the COP an adversary can read a near-complete roster of it. The
Marti REST API — when reachable over plaintext HTTP `8080` (a common default and
a common misconfiguration) — answers questions about every connected end-user
device (EUD), callsign, group, contact endpoint, and video feed **without a
client certificate**. The effect: the attacker learns who is on the map, what
they are called, which groups/channels exist, and where the video is, turning a
blind injection or impersonation into a targeted one. Nothing on the map changes,
so operators see nothing; the only trace is in server access telemetry.

## Preconditions / Required access
- Network reachability to the TAK Server's Marti/API HTTP port (`8080`), or an
  HTTP-exposed API on another port. This is the **P0 (on-path / no TAK
  credentials)** position: the attacker needs an IP route to the listener, not an
  enrolled cert. Reachability typically comes from a flat network segment, an
  exposed cloud security group, or a reverse proxy that forwards `8080`.
- No role, no mission membership, and (in the misconfigured case) **no mTLS
  session** — the whole point of this technique is that the endpoints answer
  anonymously. Where the operator has correctly bound Marti to HTTPS `8443`
  behind mutual TLS, this degrades to a P1 technique (a valid cert is then
  required) and overlaps with [TAK-COL-001](../TAK-COL-001-passive-cop-subscription/README.md).

## Attack
The trust assumption abused is **"the Marti API is only reachable by trusted
clients, so it need not authenticate per request."** In a hardened deployment
Marti is served over HTTPS `8443`/`8446` and gated by the same X.509 client cert
as the CoT stream. In practice the plaintext HTTP connector on `8080` is
frequently left enabled (it is convenient for health checks, plugins, and
data-package downloads) and either unauthenticated or behind a proxy that strips
the cert requirement. An attacker who can reach `8080` simply issues GETs:

- `/Marti/api/clientEndPoints` — every EUD the server knows: callsign, UID, last
  report time, and the contact endpoint (IP:port:proto) it connects from.
- `/Marti/api/contacts/all` — the contact list (callsign + UID + endpoint) as a
  client would fetch it, i.e. the live roster.
- `/Marti/api/groups/all` and `/Marti/api/groups/members` — the group/channel
  topology and who is in each, which reveals the ACL structure and operational
  cells.
- `/Marti/api/version`, `/Marti/api/version/config` — server build and config
  fingerprint for vuln matching.
- `/Marti/api/video` (and `/Marti/vcm`) — registered video feeds, including feed
  aliases and stream URLs.
- `/Marti/api/cot/xml/<uid>` and mission/data-sync listings on the same connector
  may further leak last-known positions and shared packages.

Each response is sender-independent ground truth assembled by the server, so the
attacker obtains the same picture an authenticated operator would — minus the
authentication. The harvested UIDs and callsigns are exactly the values that are
sender-asserted and unbound from any cert on the CoT stream, so this directly
arms downstream impersonation, force-delete (`t-x-d-d`), and targeted GeoChat
techniques.

### Illustrative artifact (lab-only, fabricated)
```http
GET /Marti/api/clientEndPoints HTTP/1.1
Host: 10.13.37.5:8080
Accept: application/json
User-Agent: curl/8.4.0

HTTP/1.1 200 OK
Content-Type: application/json

{ "version":"3", "type":"com.bbn.marti.remote.ClientEndpoint", "data":[
  { "callsign":"LAB-ALPHA",  "uid":"GHOST-1138",
    "lastEventTime":"2026-06-20T14:03:11Z",
    "lastStatus":"Connected",
    "callsignEndpoint":"192.0.2.41:43210:tcp" },
  { "callsign":"LAB-BRAVO",  "uid":"ANDROID-deadbeef",
    "lastEventTime":"2026-06-20T14:02:58Z",
    "lastStatus":"Connected",
    "callsignEndpoint":"192.0.2.77:51002:tcp" }
] }
```
```http
GET /Marti/api/groups/members?group=LAB-CELL-1 HTTP/1.1
Host: 10.13.37.5:8080
# -> 200 OK, lists callsigns/UIDs in group "LAB-CELL-1" (all fabricated)
```

## Observable artifacts
This technique is loud in exactly one place — the API access log — and silent
everywhere the operators are looking. Concrete signals:

- **Server telemetry (primary):** `takserver-api.log` (and the access log behind
  the `8080` connector) records each GET: timestamp, source IP, path, status,
  user-agent, and — critically — **whether an authenticated principal / cert CN
  was associated**. Enumeration shows up as a burst of GETs to
  `clientEndPoints`, `contacts/all`, `groups/*`, `video` from a single source
  with **no associated cert/principal**.
- **Path/method shape:** read-only `GET`s sweeping multiple distinct Marti
  resources in a short window — a fingerprint unlike a normal client, which polls
  a small, stable set of endpoints tied to its own session.
- **Source-IP provenance:** the source IP is **not in the set of known EUD
  endpoints** (compare against the very `callsignEndpoint` values Marti itself
  reports, or DHCP/asset inventory). Genuine API traffic originates from EUDs or
  the loopback/plugin host; enumeration comes from an unexpected host.
- **Transport mismatch:** the request arrives on plaintext `8080` rather than the
  mTLS `8443`/`8446` connectors, and/or with **no preceding TLS handshake** on
  the CoT stream port `8089` from that IP.
- **User-agent / JA3:** `curl`, `python-requests`, scanners, or empty UAs instead
  of the ATAK/iTAK/WinTAK or plugin user-agents; a network sensor can also flag
  the client-hello JA3 as a non-EUD client.
- **Reachability itself:** `8080` answering Marti paths from off-segment is a
  standing misconfiguration finding even before any single request — a port-scan/
  config audit surfaces it.

## Detection (conceptual)
Detection theme: this is primarily **T4 rate/volume anomalies** and **T9
network/transport fingerprinting**, with a strong assist from **T1
cert<->identity binding** (here, the *absence* of a cert binding on an API call
is itself the signal). The logic: every legitimate Marti read should be
attributable to a known EUD source and, on a hardened server, to a client cert.
An anonymous, off-roster source sweeping enumeration endpoints over plaintext is
the anomaly.

```text
# pseudocode — runs over takserver-api.log / 8080 access log (+ optional wire tap)
KNOWN_EUD_IPS = { endpoint.ip for endpoint in marti.clientEndPoints }  # self-describing roster
ENUM_PATHS    = { "/Marti/api/clientEndPoints", "/Marti/api/contacts/all",
                  "/Marti/api/groups/all", "/Marti/api/groups/members",
                  "/Marti/api/video", "/Marti/vcm" }

for each http_request R in api_access_log:
    misconfig = (R.port == 8080 or R.scheme == "http")     # plaintext connector reachable
    anon      = (R.cert_cn is None and R.principal is None) # no mTLS / no auth principal
    off_roster= (R.src_ip not in KNOWN_EUD_IPS and not is_loopback(R.src_ip))
    nonclient = (R.user_agent not in KNOWN_TAK_UAS)         # curl/requests/scanner/empty

    if R.path in ENUM_PATHS and (anon or off_roster):
        raise alert("marti-enum", src=R.src_ip, path=R.path,
                    reasons=[misconfig, anon, off_roster, nonclient])

# volume layer: catch the sweep even if a single GET looks benign
window(60s).group_by(src_ip):
    if count(distinct ENUM_PATHS hit) >= 3 and any(anon or off_roster):
        raise alert("marti-enum-sweep", src=src_ip)

# config layer (standing finding): treat 8080 reachable off-segment as a misconfiguration
if scan(server).port(8080).answers("/Marti/api/version"):
    raise finding("marti-8080-exposed")
```

**Confounders / false positives:** legitimate operational sources do hit these
endpoints — TAK plugins, federation/health-check tooling, the WebTAK UI, load
balancers, and admin scripts — often from the loopback or a fixed management
host and sometimes over `8080` by design. Tune by allow-listing known
plugin/management source IPs and their user-agents, and by treating the
*combination* (anonymous + off-roster + multi-endpoint sweep) as the trigger
rather than any single GET. A monitoring system polling `/Marti/api/version` will
otherwise generate steady benign traffic to one endpoint — scope the sweep rule
to the roster/group/video paths.

## Mitigations / hardening
- **Do not expose the plaintext `8080` connector** beyond loopback. Terminate
  Marti on HTTPS `8443`/`8446` and require the same mutual-TLS client cert as the
  CoT stream (`CoreConfig.xml` connector config); bind any HTTP listener to
  `127.0.0.1` for local plugins only.
- **Network-segment the API.** Restrict `8080`/`8443` to the EUD subnet and
  management hosts with host firewall / security-group rules; never route the API
  port to the internet or a guest VLAN.
- **Front with an authenticating reverse proxy** if HTTP must be exposed, and
  ensure the proxy enforces (not strips) client-cert auth before forwarding.
- **Monitor as above** — ship `takserver-api.log` to the SIEM and alert on
  anonymous/off-roster enumeration; periodically scan your own perimeter for
  `8080` answering Marti paths.
- **Minimize what Marti volunteers** where configurable (e.g. restrict
  unauthenticated `version`/config disclosure), reducing fingerprint value.

## Notes & open questions
- Endpoint names and response shapes vary across TAK Server, OpenTAKServer,
  FreeTAKServer, and taky; the canonical Marti paths above match upstream TAK
  Server / OpenTAKServer. An open task is a civilian-lab matrix of *which*
  endpoints each implementation exposes anonymously by default.
- This is a discovery primitive that **arms** other techniques: the harvested
  callsign/UID/group set feeds impersonation, force-delete (`t-x-d-d`), and
  targeted GeoChat. Relates to [TAK-COL-001](../TAK-COL-001-passive-cop-subscription/README.md)
  (passive COP subscription, the P1 cert-holding analogue) and
  [TAK-DIS-002](../TAK-DIS-002-exposed-server-datapackage-discovery/README.md)
  (exposed-server data-package discovery on the same HTTP surface).
- Open question: can roster enumeration be distinguished from a benign new
  plugin's first poll *without* an allow-list — e.g. by request-timing/ordering
  signatures? Candidate for the T3 injection-cleanliness theme applied to HTTP
  access patterns rather than CoT.
