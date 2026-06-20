# The TAK-ATK lab

A self-contained, **isolated** civilian TAK environment to reproduce techniques
and — the point — capture the telemetry that the detections in
[`../docs/DETECTION-THEMES.md`](../docs/DETECTION-THEMES.md) run on.

> **Before anything:** read [`../docs/ETHICS-AND-AUTHORIZATION.md`](../docs/ETHICS-AND-AUTHORIZATION.md).
> Run this on an **isolated network/VM/namespace** with no route to any
> production or operational TAK system. Use throwaway certs and fabricated data.

## Pick a server (all civilian, no DoD credentials)

| Server | Why use it | Get it |
|---|---|---|
| **taky** | Fastest path to a real CoT broker. `pip install taky`; `takyctl` mints CA/server/client certs (models the "attacker holds a cert" precondition). XML over 8089/8088. | <https://github.com/tkuester/taky> |
| **OpenTAKServer** | Persists CoT into a clean relational schema (`cot`/`euds`/`points`) — the **best queryable detection substrate** — plus a RabbitMQ broker tap and the unauthenticated-8080 surface to study. | <https://docs.opentakserver.io/> |
| **Cloud-RF/tak-server** | MIT Docker-Compose wrapper around the **official** TAK Server release — the most realistic stack (8089/8443/8446/8080 + Postgres, federation, cert signing). Requires accepting the TAK license and downloading the release (free [tak.gov](https://tak.gov/) registration). | <https://github.com/Cloud-RF/tak-server> |
| **FreeTAKServer 1.9.8** | **Only** to reproduce the 2022 web CVE cluster ([`TAK-PRV-001`](../techniques/TAK-PRV-001-authenticateuser-sqli/), [`TAK-PRV-002`](../techniques/TAK-PRV-002-callsign-stored-xss/), [`TAK-PER-003`](../techniques/TAK-PER-003-missionupload-path-traversal/), [`TAK-PER-004`](../techniques/TAK-PER-004-forged-cookie-admin-takeover/)). **Pin 1.9.8, run network-isolated, never expose** — it is intentionally vulnerable. | <https://github.com/FreeTAKTeam/FreeTakServer> |

## Quickstart — taky (least friction)

```bash
pip install taky
takyctl setup                       # generates CA + server cert in ~/taky
takyctl build_client lab-alpha      # mint a client cert/key (your "held cert")
taky                                # CoT broker on TLS 8089 (and 8088 cleartext if configured)

# In another shell, drive it with the lab injector:
cd lab/injectors
python3 cot_inject.py --no-tls --port 8088 ghost --count 5 --hostile     # easiest to sniff
# or over mTLS with the cert you just built:
python3 cot_inject.py --port 8089 --cert ~/taky/lab-alpha.crt \
        --key ~/taky/lab-alpha.key --cafile ~/taky/ca.crt --insecure pli
```

Point a real **ATAK-CIV / iTAK / WinTAK** client at the same lab server (import
the data package `takyctl` produces) to see how injected events render — and to
generate authentic "benign" PLI for a labeled corpus.

## Capture telemetry (the detection substrate)

While injecting, capture in parallel ([`../docs/TELEMETRY.md`](../docs/TELEMETRY.md)):

```bash
# Network: CoT on the wire (cleartext/mesh is readable; mTLS gives you JA3 + flow)
sudo tcpdump -i lo -w cot.pcap 'tcp port 8088 or tcp port 8089 or udp port 6969'

# Server: tail the CoT store / logs
#   taky:           stdout / configured log
#   OpenTAKServer:  query the cot/euds/points tables (best for SQL detections)
#   TAK Server:     takserver-messaging.log, takserver-api.log, marti_data_access_audit_log
```

Then port a technique page's conceptual detection to a query over your capture
and measure true/false positives. Build `datasets/benign/` vs
`datasets/malicious/` as you go — a labeled CoT corpus is one of the field's
[open gaps](../docs/PRIOR-ART.md).

## docker-compose

[`docker-compose.yml`](docker-compose.yml) is a **template** (OpenTAKServer +
Postgres + a capture sidecar). Read the comments and adapt image tags/versions to
the current release before `docker compose up`. The `taky` quickstart above needs
no Docker and is the recommended starting point.
