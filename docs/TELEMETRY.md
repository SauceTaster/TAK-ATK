# Telemetry & Log Sources — the SIEM substrate for TAK detection

Detections are only as good as the data they run on. This page inventories what
a civilian TAK deployment can emit, where it lives, and what each source is good
for. It is the bridge between the technique pages (which name *observable
artifacts*) and a real SIEM/IDS pipeline.

> **First hardening action for any SOC:** turn the optional audit logging **on**,
> ship it off-box, and **alert if it is turned off again** — disabling the audit
> logger is itself an anti-forensics signal (detection theme **T7**; see
> [`TAK-COL-002`](../techniques/TAK-COL-002-mission-bulk-exfiltration/) and
> [`TAK-EVA-003`](../techniques/TAK-EVA-003-connector-hardening-downgrade/)).

## 1. TAK Server native logs

| Source | Contains | Best for |
|---|---|---|
| `takserver-messaging.log` | CoT streaming / messaging subsystem: connections, subscriptions, message flow, errors. | Connection/identity events, message-rate outliers, rogue-client cadence. |
| `takserver-api.log` | Marti REST/API activity. | Marti enumeration, mission/video/cert API calls, admin actions. |
| `marti_data_access_audit_log` | **Opt-in** logback logger: who accessed which data resource. | Mission/data-package read/exfil baselining. **Off by default; can be silently disabled.** |
| `CoreConfig.xml` | Server configuration (connectors, auth, groups, federation, cert signing). | Treat as a *detection input via change-detection* — diff it (see §4). |
| Federation logs | Federate connect/disconnect, group mapping exchange. | Cross-org provenance, rogue-peer detection. |
| Cert-signing events (8446) | `signClient` issuance. | Rogue-cert persistence. |

> ⚠️ TAK Server logging is **availability/debug-oriented**, not a security-event
> schema. There is no published security-event taxonomy, and the audit log's
> field format is effectively reverse-engineered from source. Plan to **enrich**:
> parse, normalize, and join (see §5).

## 2. The CoT stream itself (the highest-value tap)

The single richest source is **the CoT going across the bus**, captured at:

- **A server-side tap / broker subscriber** — a privileged read-only client (or
  the OpenTAKServer RabbitMQ broker) that sees all routed CoT, joined to the
  emitting cert session. This is where the **flagship cert↔identity binding
  detection** ([`DETECTION-THEMES.md`](DETECTION-THEMES.md)) lives.
- **A network sensor (Zeek + Spicy / Suricata)** — parse CoT off the wire into
  structured fields. On mTLS 8089 the payload is opaque, so the network sensor
  contributes **JA3/JA3S** client fingerprints and flow metadata; on cleartext
  or mesh it parses the `0xbf` framing directly.

A normalized CoT event record for the SIEM should carry at least:

```
ts, uid, type, affiliation, dimension, how, lat, lon, hae, ce, le,
time, start, stale, callsign, group, takv_device, takv_platform,
track_course, track_speed, detail_size, detail_namespaces,
src_ip, tls_cert_cn, tls_cert_serial, tls_ja3, ingest_channel,
federate_peer (nullable), federate_group_map (nullable)
```

The last block — **cert/flow/provenance enrichment** — is exactly the context
the CoT payload omits, and is what makes most detections in this repo possible.

## 3. Relational CoT store (OpenTAKServer)

OpenTAKServer persists CoT into a clean relational schema (`cot`, `euds`,
`points` tables). This is the **best queryable substrate** for analytic
detections — kinematic plausibility, cert↔uid binding, affiliation-flip, and
stale/replay checks are all natural SQL window-function queries (e.g. `LAG()`
over `points` partitioned by `uid` ordered by `time`). The technique pages
express detection as conceptual logic + pseudocode; porting them to SQL/SPL/EQL
against this schema is straightforward.

## 4. Configuration & file-integrity monitoring (FIM)

Several persistence/evasion techniques manifest only as **file/config changes**.
Put these under FIM (Wazuh/auditd/`AIDE`) with diff alerting:

| Path / object | Watches for |
|---|---|
| `/opt/tak/CoreConfig.xml` | Connector hardening downgrade, auth weakening, new federation/group elements ([`TAK-EVA-003`](../techniques/TAK-EVA-003-connector-hardening-downgrade/), [`TAK-CMD-002`](../techniques/TAK-CMD-002-rogue-federation-peer/)). |
| `fed-truststore.jks` | New CA aliases = new federation trust ([`TAK-CMD-002`](../techniques/TAK-CMD-002-rogue-federation-peer/)). |
| Plugins directory / `*.jar` | Malicious plugin persistence ([`TAK-PER-005`](../techniques/TAK-PER-005-mission-plugin-persistence/)). |
| Cert store / issued-cert inventory | Rogue cert issuance ([`TAK-PER-001`](../techniques/TAK-PER-001-rogue-cert-issuance/)). |
| Web/template roots | Path-traversal file write ([`TAK-PER-003`](../techniques/TAK-PER-003-missionupload-path-traversal/)). |

## 5. Enrichment data you must supply

Most detections need a *baseline of normal* that TAK does not provide. Maintain
and feed the SIEM:

- **Enrolled-EUD roster** (`/Marti/api/clientEndPoints`) — the set of legitimate
  `uid`/callsign/cert mappings. Anything off-roster is suspect.
- **Cert→callsign convention** — by deployment convention CN == callsign, so a
  CoT `callsign` that disagrees with its session cert CN is high-fidelity signal.
- **Per-type kinematic ceilings** — max plausible speed/accel per dimension
  (dismount/vehicle/air/sea).
- **Approved baselines** — known camera/RTSP ranges, allowlisted map-source/
  data-package hosts, the legitimate set of TAK speakers and federation peers,
  the expected `detail` element set.

## 6. Host & network sources (generic but essential)

- **JA3/JA3S** (Suricata/Zeek) on 8089 to separate genuine ATAK/WinTAK/iTAK from
  `pytak`/`takproto`/`goatak` injectors ([`TAK-EVA-001`](../techniques/TAK-EVA-001-rogue-client-fingerprint/)).
- **NetFlow / conn logs** to spot CoT-port use without a TLS handshake (cleartext),
  new TAK speakers, and outbound federation to unknown endpoints.
- **`auditd` / process monitoring** for `UserManager.jar` execution and new
  listeners on client hosts.
- **Reverse-proxy logs** with request bodies visible, for the web-layer CVEs
  (SQLi, path traversal, XSS payloads in callsign).

## Port reference

| Port / address | Service |
|---|---|
| 8089/tcp (TLS) | CoT streaming (mTLS) |
| 8088/tcp | CoT streaming (cleartext, if enabled — avoid) |
| 8080/tcp | Marti HTTP (often unauthenticated) |
| 8443/tcp (TLS) | Marti HTTPS / WebTAK |
| 8446/tcp (TLS) | Certificate signing |
| 9000,9001,9100-9103/tcp | Federation |
| 239.2.3.1:6969/udp | Mesh SA multicast |
| 5432/tcp | PostgreSQL (server backend) |
