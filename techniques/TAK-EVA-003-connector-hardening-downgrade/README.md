---
id: TAK-EVA-003
title: Connector Hardening Downgrade
tactic: Defense Evasion
status: theoretical
coverage: both
position: P3
components: [TAK Server, CoreConfig.xml, Admin UI, WebTAK, Marti REST]
civ_tooling: true
tooling: [TAK Server, OpenTAKServer]
detectability: medium
references:
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
---
# TAK-EVA-003 — Connector Hardening Downgrade

## Summary
An adversary who already controls the TAK Server host quietly rewrites `<connector>` elements in `CoreConfig.xml` to re-expose the Admin UI / WebTAK or drop the mutual-TLS requirement on an internet-reachable port. The effect on the Common Operating Picture is indirect but severe: a previously locked-down management surface becomes reachable again, giving the operator a false sense that the server is hardened while the adversary keeps (or re-grants) a low-friction door into certificate issuance, user/group administration, and the full COP. Because the COP itself looks normal, defenders staring at the map see nothing — the change lives in config, not in CoT.

## Preconditions / Required access
- Server foothold (P3): filesystem write to `CoreConfig.xml` plus the ability to restart or hot-reload the TAK Server process (or wait for the next restart). This is the assume-breach baseline for this page — the adversary is already root/`tak`-user on the host.
- No CoT client cert or operator role is required; the manipulation is entirely server-side configuration, which is exactly why it evades client-binding detections (T1).
- Re-exposure only matters if a network path exists: the relevant connector port (e.g. 8443 Admin UI/WebTAK, 8446 cert-signing, 8080 plaintext Marti, 8452 alt management) must be reachable from the adversary's vantage — directly, via the host's own egress, or through a NAT/port-forward the adversary also controls.

## Attack
TAK Server's listening surface is defined by `<connector>` elements under `<network>` in `CoreConfig.xml`. Each connector binds a `port` and carries security-relevant attributes — most importantly `tls`/`clientAuth` (whether the port demands a client X.509 cert), `enableAdminUI`, `enableWebtak`, and `enableNonAdminUI`. Hardening guidance is to serve management surfaces only on a mutual-TLS connector, disable WebTAK/Admin UI on any port that is reachable from untrusted networks, and never run an unauthenticated plaintext connector. The trust assumption being abused is operational: **the running security posture is whatever the file currently says, and nobody re-derives "is the Admin UI reachable?" after deployment.** The config is treated as write-once-at-install.

The downgrade is a handful of attribute flips on an existing or newly-added connector:
- `clientAuth="false"` (or removing it) on a TLS connector — the port now accepts any TLS client; the cert no longer gates access, collapsing authentication to whatever the web layer enforces (often just a session login the adversary already owns).
- `enableAdminUI="true"` / `enableWebtak="true"` / `enableNonAdminUI="true"` on a connector that previously had them off — the management console and WebTAK browser client become reachable on that port again.
- Adding a fresh `<connector port="8452" ...>` with weak attributes, leaving the original hardened connector untouched so a quick visual diff of the "main" connector looks clean.
- Demoting cert-signing (8446) or Marti (8080/8443) auth so enrollment / data-access endpoints answer without a client cert.

Once reloaded, the server itself advertises the weakened posture to anyone who scans it. The adversary needs no further CoT activity; the door is the payload. This pairs naturally with disabling the `marti_data_access_audit_log` (an anti-forensics move) so that subsequent reads through the re-opened surface leave no record.

### Illustrative artifact (lab-only, fabricated)
Before (hardened) — management only on a mutual-TLS connector:
```xml
<network ...>
  <connector port="8089" clientAuth="true" _name="https"/>
  <connector port="8443" tls="true" clientAuth="true"
             enableAdminUI="false" enableWebtak="false"
             enableNonAdminUI="false" _name="cert_https"/>
</network>
```
After (downgraded) — auth dropped and UIs re-exposed, plus a stealth side-door:
```xml
<network ...>
  <connector port="8089" clientAuth="true" _name="https"/>
  <connector port="8443" tls="true" clientAuth="false"
             enableAdminUI="true" enableWebtak="true"
             enableNonAdminUI="true" _name="cert_https"/>
  <!-- new unauthenticated side-door on a non-obvious port -->
  <connector port="8452" tls="true" clientAuth="false"
             enableAdminUI="true" enableWebtak="true" _name="lab_alt_mgmt"/>
</network>
```
Fabricated lab context only: host LAB-ALPHA, no real addresses. The reachable-from-internet check would be performed against a lab range, never a production target.

## Observable artifacts
- **Config delta:** `CoreConfig.xml` content/mtime change where the touched lines are `<connector>` attributes — specifically `clientAuth`, `enableAdminUI`, `enableWebtak`, `enableNonAdminUI`, or a brand-new `<connector port=...>`. A file-integrity baseline captures both the old and new attribute values.
- **Process/restart telemetry:** TAK Server logs a config load / connector bind on (re)start; `takserver-api.log` and `takserver-messaging.log` show the service coming up, and the bound-port list in startup logs now includes a port or UI that was previously absent. An out-of-band restart (no change ticket) is itself a signal.
- **New listener on the host:** the OS now has a socket listening on a port (e.g. 8452) or the existing 8443 now answers HTTP without presenting a client-cert challenge. `ss`/`netstat` inventory diffs and host-based listener monitoring catch this.
- **External reachability change:** an authorized external scanner that previously got "connection requires client certificate" / closed on 8443/8446/8452 now gets a TLS handshake that completes without a client cert and serves the Admin UI/WebTAK login. The TLS handshake no longer sends a CertificateRequest.
- **Access pattern follow-on:** Admin UI / WebTAK / Marti requests in `takserver-api.log` arriving on a connector or from a source that historically never carried management traffic; a sudden gap where `marti_data_access_audit_log` stops growing (audit silently disabled) is a correlated anti-forensics tell.

## Detection (conceptual)
Primary detection is **config/change detection (T7)** applied to connector security attributes, corroborated by an external/host reachability probe and by **rate/asymmetry follow-on (T4)** on the re-opened surface. Treat `CoreConfig.xml` as a watched, version-controlled artifact: parse it, extract a normalized security posture per connector, and diff against the last-known-good baseline rather than diffing raw text (so reformatting or comment churn does not bury the one meaningful flip). Alert on any transition toward weaker auth or newly-enabled management UI, and on any new connector entirely. Independently and on a schedule, probe the management ports from an out-of-server vantage and assert that ports expected to be cert-gated still issue a CertificateRequest and that Admin UI/WebTAK is not served where it should be off — config and reality must agree.

```
baseline = load_known_good_connectors(CoreConfig.xml)   # per port: {tls, clientAuth, adminUI, webtak, nonAdminUI}

on FIM_event(CoreConfig.xml) or scheduled_audit:
    current = parse_connectors(CoreConfig.xml)
    for port in union(baseline, current):
        b = baseline.get(port);  c = current.get(port)
        if b is None and c is not None:
            alert("new connector exposed", port, c, severity=HIGH)
        elif weaker_auth(b, c):                 # clientAuth true->false, tls on->off
            alert("connector auth downgraded", port, b, c, severity=HIGH)
        elif ui_newly_enabled(b, c):            # adminUI/webtak/nonAdminUI false->true
            alert("management UI re-exposed", port, b, c, severity=HIGH)

    for port in mgmt_ports():                   # 8443, 8446, 8452, ...
        probe = tls_probe(host, port)           # from an external/segmented vantage
        if expected_client_auth(port) and not probe.sent_certificate_request:
            alert("port answers without client-cert challenge", port)
        if not expected_ui(port) and probe.serves_admin_or_webtak():
            alert("admin/webtak reachable where disabled", port)

    if audit_log_growth_stalled(marti_data_access_audit_log):
        raise_correlated("audit logging silenced near config change")
```

**Confounders / false positives:** legitimate administrators do reconfigure connectors — opening WebTAK for a sanctioned rollout, standing up a new port for a federation or load-balancer change, or temporarily relaxing `clientAuth` during enrollment troubleshooting. Cluster/HA deployments and config-management tools (Ansible/Puppet) will rewrite `CoreConfig.xml` on a normal cadence and can shuffle attribute order. Suppress by tying alerts to an approved change window / change-ticket reference and by baselining the config-management tool's own writes; treat only *unscheduled* downgrades, or downgrades not reflected in the IaC source of truth, as incidents.

## Mitigations / hardening
- Keep `CoreConfig.xml` under version control / IaC and enforce it as the source of truth; reconcile the running file against the declared state on a schedule and alert on drift.
- File-integrity monitoring on `CoreConfig.xml` (and `fed-truststore.jks`, plugin and cert dirs) with restricted write perms; require restarts to flow through change management.
- Network-segment management ports (8443/8446/8452) behind a VPN/bastion so a config flip alone does not yield internet reachability; pair with an external scanner that fails the build/alert if a management UI is reachable.
- Never serve Admin UI / WebTAK on a `clientAuth="false"` or plaintext connector; keep cert-signing (8446) mutual-TLS only.
- Protect the audit trail: make `marti_data_access_audit_log` disablement itself an alertable event, and ship logs off-host so a P3 adversary cannot quietly trim them.

## Notes & open questions
- This is config-plane evasion, not CoT-plane: client-cert binding (T1) and kinematic checks (T2) are blind to it by construction, which is the point — detection must live in FIM + reachability probing (T7) plus follow-on access analytics (T4).
- Relates to other P3 server-foothold and anti-forensics techniques: audit-log silencing and truststore tampering (federation provenance, T6) are natural companions; a downgraded connector is often the *enabler* for re-establishing access after partial eviction.
- Open question: deriving "expected posture per port" automatically across heterogeneous civ deployments (vanilla TAK Server vs. OpenTAKServer, which surfaces these settings differently) without a hand-maintained baseline — and whether an external scanner can distinguish a sanctioned WebTAK rollout from a malicious re-exposure without out-of-band change context.
