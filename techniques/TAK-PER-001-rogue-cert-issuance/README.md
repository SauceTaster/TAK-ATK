---
id: TAK-PER-001
title: Rogue Cert Issuance
tactic: Persistence
status: theoretical
coverage: both
position: P2
components: [TAK Server, OpenTAKServer, Marti API, cert-signing (8446), CoreConfig.xml, TLS/8089]
civ_tooling: true
tooling: [curl, openssl, TAK Server CA, takserver-api.log]
detectability: medium
references:
  - "[OpenTAKServer security/Marti docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
---
# TAK-PER-001 — Rogue Cert Issuance

## Summary
An adversary with access to the TAK Server certificate-signing endpoint mints additional **trusted client certificates** for itself. Because every CoT producer authenticates the *connection* with an X.509 client cert that the server's own CA signed, a self-issued cert grants durable, first-class standing on the 8089 stream — a fresh identity that can populate, edit, or delete tracks on the Common Operating Picture. The defining property is **persistence**: a rogue cert survives the victim's password resets, session revocation, and even rotation of the originally-phished credential, because it is a standalone credential anchored to the server CA, not to a login session. To the operator the new identity looks indistinguishable from a legitimately enrolled teammate.

## Preconditions / Required access
- **P2 (privileged client / mission owner)** is the default framing: valid credentials for the Marti cert-signing API (`8446`) — obtained via a legitimate admin/enrollment account, phished/replayed Basic-auth creds, or a leaked enrollment secret. TAK Server gates `signClient` behind authentication; the freely-registerable server and OpenTAKServer expose equivalent self-enrollment flows.
- Alternatively, **P3 (server foothold)** if the adversary can edit `CoreConfig.xml` to set `<certificateSigning CA="TAKServer">` (or point `MicrosoftCAConfig` at an attacker-controlled CA / template), turning the server into an issuing authority under their control and removing manual approval from the loop.
- No special CoT *role* is required once the cert exists; the cert authenticates the connection and the attacker then asserts whatever `uid`/`callsign`/`__group` they like (see TAK-IMP-001 family — identity fields are sender-asserted, not bound to the cert).

## Attack
TAK Server's enrollment design lets an authenticated client submit a CSR and receive a CA-signed client cert from the Marti TLS API, typically:

- `POST /Marti/api/tls/signClient` and `POST /Marti/api/tls/signClient/v2` on **HTTPS 8446**, HTTP **Basic** auth, body = a PEM/DER CSR.
- Supporting reads: `GET /Marti/api/tls/config` (CA/profile metadata) and `GET /Marti/api/tls/profile/enrollment` (the enrollment package, including the trust chain).

The **trust assumption abused** is that *possession of valid signing credentials equals authorization to create a new long-lived peer identity*. The CA signs whatever Subject the CSR carries; by convention the CN becomes the callsign, but nothing forces the CN to match the requesting account, an approved roster entry, or naming convention. Once signed, the cert is a bearer credential: it is not tied to the originating session, has its own (often multi-year) validity window, and is honored on 8089 until it expires or lands on a CRL/denylist the server actually consults. Revoking the human account or resetting its password does **not** invalidate the already-issued cert — that is the persistence payoff.

The `CoreConfig.xml` variant is even more durable: flipping `certificateSigning` to use the built-in TAKServer CA (or repointing the Microsoft CA template) lets the attacker self-service certs with no human approval gate, and bakes the capability into server config so it persists across restarts.

### Illustrative artifact (lab-only, fabricated)
```http
POST /Marti/api/tls/signClient/v2?clientUid=GHOST-1138 HTTP/1.1
Host: takserver.lab.invalid:8446
Authorization: Basic bGFiLWFkbWluOmZ ake-creds-DO-NOT-USE
Content-Type: application/pkcs10

-----BEGIN CERTIFICATE REQUEST-----
MIIB(fabricated CSR — Subject CN=LAB-ALPHA, O=lab)... 
-----END CERTIFICATE REQUEST-----
```
```xml
<!-- CoreConfig.xml fragment (fabricated) flipping the signer to the built-in CA -->
<certificateSigning CA="TAKServer">
  <certificateConfig><nameEntries/></certificateConfig>
  <TAKServerCAConfig keystore="JKS" keystoreFile="certs/files/ca.jks"
                     keystorePass="FAKE-PASS" validityDays="3650"
                     signatureAlg="SHA256WithRSA"/>
</certificateSigning>
```
The signed cert is then used to open a normal mutual-TLS session on 8089 and emit CoT as `CN=LAB-ALPHA` / callsign `LAB-ALPHA`.

## Observable artifacts
- **API telemetry (`takserver-api.log` / OpenTAKServer API logs):** `signClient` / `signClient/v2` requests — source IP, authenticating principal, requested `clientUid`/Subject CN, timestamp. Spikes, off-hours requests, repeated signings from one principal, or CNs that violate naming convention are all visible here.
- **Issued-cert inventory drift:** the server's signed-cert store / enrollment DB gains entries with no matching approved-enrollment record. The total count of valid client certs diverges from the count of sanctioned operators.
- **Config change:** any edit to `<certificateSigning>` / `<TAKServerCAConfig>` / `MicrosoftCAConfig` in `CoreConfig.xml`, or to the CA keystore (`ca.jks`) — a FIM-detectable mutation.
- **New CN on the wire:** a fresh client-cert CN appears on a mutual-TLS session on **8089** that has *no preceding enrollment event* in the API logs — the connection precedes (or never has) a legitimate `signClient` approval for that CN.
- **Cross-source mismatch:** the cert CN connecting on 8089 is not in the org's roster / IdP / approved-callsign list, yet immediately begins asserting `uid`/`callsign`/`__group`.
- **Anti-forensics tell:** the `marti_data_access_audit_log` or API logging being silently disabled around the time of issuance.

## Detection (conceptual)
Detection rests on three reconciliations: **issuance vs. approval**, **config integrity**, and **first-seen identity vs. enrollment history**. The flagship cross-cutting theme here is **Cert↔callsign/UID/group binding (T1)** extended *backwards* to the moment of issuance, plus **Mission/config change detection (T7)** on the signing config and **Rate/volume anomalies (T4)** on the signing endpoint.

Logic: maintain an authoritative inventory of *approved* enrollments (operator → expected CN). Every `signClient` event must map to an approval; every cert presented on 8089 must map to an issuance that mapped to an approval. Any break in that chain — a signing with no approval, a connecting CN with no signing record, a CN that violates convention, or a config flip of the signer — is an alert.

```text
# 1. Issuance without approval
on signClient_request(principal, subjectCN, ts, src):
    if subjectCN not in naming_convention(org):       alert("non-convention CN", HIGH)
    if not approval_exists(principal, subjectCN):      alert("cert issued w/o approved enrollment", HIGH)
    if off_hours(ts) or rate(principal, window=1h) > baseline_p95:
                                                       alert("anomalous signing volume/time", MED)
    inventory.add(subjectCN, issued_by=principal, ts)

# 2. Config integrity (FIM)
on file_change(CoreConfig.xml | ca.jks):
    d = diff(prev, curr)
    if d touches certificateSigning|TAKServerCAConfig|MicrosoftCAConfig:
        alert("signing authority/config changed", HIGH)

# 3. First-seen CN on 8089 with no issuance trail
on tls_session_open(cn, ts):
    if cn not in inventory and cn not in roster:
        alert("unenrolled cert active on CoT stream", HIGH)
    elif inventory[cn].first_seen is None:
        inventory[cn].first_seen = ts   # benign first connect of a known-issued cert
```

**Confounders / false positives:** legitimate bulk enrollment events (new team onboarding, exercise spin-up), automated/CI device provisioning, CN naming conventions that legitimately drift over time, and clock skew between API logs and stream logs that makes a valid cert appear to connect "before" its issuance. Tune by allow-listing sanctioned provisioning principals/windows and by reconciling against the ticketing/approval system of record rather than raw counts.

## Mitigations / hardening
- Require an **out-of-band approval** step for `signClient` (manual or workflow-gated); do not auto-sign on auth alone.
- Treat signing credentials as high-value: short-lived, MFA-fronted, scoped to a dedicated principal, never shared with operator logins.
- Maintain and **reconcile an issued-cert inventory** against the approval system of record on a schedule; alert on drift.
- Enforce **CRL/OCSP or a denylist the 8089 broker actually checks**, so revoking a compromised account also kills its certs; rotate the CA if `ca.jks` is suspected exposed.
- **FIM** on `CoreConfig.xml`, the CA keystore, and the trust store; alert on any `certificateSigning` change.
- Keep `marti_data_access_audit_log` and API logging on and tamper-evident (ship off-box); alert if disabled.
- Enforce CN naming convention and short cert validity windows so rogue certs are both detectable and self-expiring.

## Notes & open questions
- Pairs tightly with the identity-spoofing techniques (relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/), sender-asserted `uid`/`callsign`/`__group` not bound to the cert) — a rogue cert is the *durable foundation* those impersonations stand on.
- Relates to [TAK-PER-002](../TAK-PER-002-malicious-datapackage-push/) (malicious data-package / preference push) and federation-trust abuse (relates to [TAK-CMD-002](../TAK-CMD-002-rogue-federation-peer/), rogue federation peer) since a self-signed federate CA is the federation analogue of this technique.
- Open question: in civilian deployments lacking centralized PKI inventory, what is the lightest-weight reliable "approval system of record" to reconcile against? Email-based enrollment leaves no machine-readable approval trail, which is precisely the gap this technique exploits.
- Open question: many small TAK/OTS deployments never configure CRL/OCSP checking on the messaging broker — quantifying how often issued certs are actually revocable in practice is unstudied.
