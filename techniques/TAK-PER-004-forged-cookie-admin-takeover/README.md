---
id: TAK-PER-004
title: Forged Cookie Admin Takeover
tactic: Persistence
status: observed
coverage: both
position: P3
components: [FreeTAKServer, FreeTAKServer-UI, Flask session, REST API, WebSocket, Admin UI]
civ_tooling: true
tooling: [FreeTAKServer, FreeTAKServer-UI, flask-unsign]
detectability: high
references:
  - "[FreeTAKServer CVE-2022-25510 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2022-25510)"
  - "[FreeTAKServer CVE-2022-25512 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2022-25512)"
  - "[FreeTAKServer issue #293 (path traversal -> RCE)](https://github.com/FreeTAKTeam/FreeTakServer/issues/293)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
---
# TAK-PER-004 — Forged Cookie Admin Takeover

## Summary
On FreeTAKServer-UI (FTS-UI) `<=1.9.8` the Flask `SECRET_KEY` that signs session cookies is hardcoded, so an adversary who knows it can mint a valid admin session offline and walk straight into the management console with no password and no login event (CVE-2022-25510). From there they own the COP's control plane: they can issue/revoke client certs, edit users and groups, and push data packages — a durable foothold that survives password resets because the forging key, not any credential, is the secret. A companion bug (CVE-2022-25512) leaks the REST API / WebSocket keys, giving the same actor authenticated programmatic access to drive CoT and server state directly. The operator sees a normal map; the breach lives entirely in who is quietly holding an admin seat.

## Preconditions / Required access
- Network reachability to the FTS-UI web service and/or the FTS REST/WebSocket API. The forging itself is **offline** — no prior account, no prior session, no on-host access is required to *compute* the cookie.
- Knowledge of the signing key. For an unpatched FTS-UI this is the **published default `SECRET_KEY`** shipped in the source/config, so it is effectively public knowledge (CVE-2022-25510). Where an operator changed it but left it readable on disk, recovery instead needs file read (a P3 server-foothold capability).
- Classified here as **P3** because the *effect* is server-control-plane takeover (cert issuance, user/group admin) equivalent to a server foothold, even though the *entry* can be achieved by an unauthenticated P0/P1 network position when the default key is in play. The leaked API/WS keys of CVE-2022-25512 similarly require only reach plus the published default.
- Vulnerable version: FTS-UI **1.9.8 and earlier**; remediated by moving off the 1.9.x line / to FreeTAKServer 2.x. Flag any deployment pinned to the affected 1.9.x line.

## Attack
Flask signs (it does **not** encrypt) the `session` cookie with an HMAC keyed by `app.secret_key`. The cookie is a base64 payload — e.g. `{"logged_in": true, "user": "administrator", "role": "admin"}` — plus a signature. The trust assumption abused is the entire security of the session: **anyone who knows `SECRET_KEY` can forge any session payload**, because the server only checks the HMAC, never re-validates that a login actually occurred. FTS-UI `<=1.9.8` ships a constant, in-repo `SECRET_KEY`, so the keyspace is a single publicly known value. The adversary sets the claims to an administrator identity, signs with the default key (e.g. via `flask-unsign --sign`), and presents the resulting cookie. The server accepts it as a fully authenticated admin — no row in the auth log, no failed-then-success sequence, no credential ever transmitted.

This is *persistence* because the forging key is independent of any user credential: rotating passwords, deleting the attacker's account, or expiring sessions does nothing as long as the key is unchanged. The adversary can re-mint a fresh admin cookie at will, indefinitely.

Once seated as admin, the abuse maps onto the COP control plane:
- **Certificate issuance / revocation** — mint new enrolled client certs (a clean P1 identity for later CoT injection; relates to [TAK-PER-001](../TAK-PER-001-rogue-cert-issuance/) Rogue Client-Certificate Issuance) or revoke legitimate ones.
- **User / group administration** — create hidden admin accounts, move users between groups to widen the broadcast set they see.
- **Data-package / config operations** — stage malicious packages (relates to [TAK-PER-002](../TAK-PER-002-malicious-datapackage-push/) Malicious Data-Package / Preference Push) or, on FTS specifically, chain into the [TAK-PER-003](../TAK-PER-003-missionupload-path-traversal/) Missionupload Path-Traversal to RCE (issue #293) for full host control.

Separately, **CVE-2022-25512** exposes the FTS REST API key and the WebSocket key through the UI, letting the adversary authenticate to the API/WS directly and inject or scrape CoT programmatically without ever touching the cookie path — a parallel, headless route to the same control plane.

### Illustrative artifact (lab-only, fabricated)
Forged cookie (decoded payload shown for clarity; all values fabricated):
```
# decoded session payload the adversary signs with the known default key
{ "logged_in": true, "user": "LAB-ADMIN", "role": "administrator" }

# resulting request to the admin UI on a lab host (defanged)
GET /administration HTTP/1.1
Host: lab-fts.invalid:5000
Cookie: session=eyJsb2dnZWRfaW4iOnRydWV9.FAKEbeef.LAB-SIGNATURE-deadbeef
```
Leaked-key abuse (CVE-2022-25512), driving the API headless with the exposed key:
```
POST /ManagePresence/postPresence HTTP/1.1
Host: lab-fts.invalid:19023
Authorization: APIKEY LAB-LEAKED-APIKEY-0000
Content-Type: application/json

{ "uid": "GHOST-1138", "callsign": "LAB-ALPHA",
  "latitude": 12.3456, "longitude": -98.7654, "type": "a-h-G" }
```
Fabricated lab context only: host `lab-fts.invalid`, key `LAB-LEAKED-APIKEY-0000`, never a real deployment.

## Observable artifacts
- **Admin session with no preceding login.** An authenticated admin request (cookie present, `logged_in`/`role=admin`) with no matching successful-login record in the FTS-UI app log within that session's lifetime. This is the flagship tell: the auth-event causal chain is broken.
- **Cookie signed by the known default key.** A captured/logged `session` cookie whose HMAC verifies under the published default `SECRET_KEY`. A detector that holds the default key can test any presented cookie offline and confirm it was minted with it.
- **Privileged actions from unfamiliar sources.** Cert generation, user/group edits, package uploads, or config changes originating from an IP / user-agent / ASN that has never carried admin traffic for this server.
- **API/WS auth using the leaked key.** REST/WebSocket calls authenticating with the CVE-2022-25512 key, especially from sources outside the normal client population, or a spike in programmatic presence/CoT posts on the API port.
- **Identity churn without enrollment.** New admin accounts or freshly issued client certs appearing without a corresponding human enrollment workflow; relates to [TAK-PER-001](../TAK-PER-001-rogue-cert-issuance/) Rogue Client-Certificate Issuance and its rogue-cert signal.
- **Version fingerprint.** The running FTS-UI advertises (or is inventoried at) a version on the affected 1.9.x line (1.9.8 or earlier) — a static precondition signal that the forging key is the default.
- **Session impossibility.** The same admin session id/cookie used from two geographically/temporally impossible sources, or reused after the legitimate admin logged out.

## Detection (conceptual)
Primary detection is a **login-causality / session-provenance** check, corroborated by **rate/asymmetry analytics (T4)** on the management plane and a static **config/version posture check (T7)**. The core idea: every admin-authenticated request must be reducible to a real, logged login from a known source. Maintain a table of established admin sessions keyed off observed successful logins; any admin action whose session was never born in a login event is forged by definition. Independently, hold the known default `SECRET_KEY` and test presented cookies against it — a positive match is near-zero-false-positive proof of forgery (or of a server still running the insecure default, which is itself actionable). Layer source-reputation: privileged operations (cert issuance, user/group mutation, package push, API-key-authenticated CoT) from an IP/UA never before seen administering this server are high-signal even absent the cookie capture. Finally, fingerprint the FTS-UI version and flag anything on the affected 1.9.x line (1.9.8 or earlier).

```
known_default_key = load_published_fts_ui_secret()      # the in-repo default
admin_logins = {}    # session_id -> {ts, src_ip, user}  built from successful-login log events

on web_request(req):
    if req.is_admin_authenticated():
        sid = req.session_id()
        # (1) login causality — Theme: session provenance
        if sid not in admin_logins:
            alert("admin session with no preceding login", sid, req.src_ip, sev=HIGH)
        # (2) cryptographic proof of forgery / insecure default
        if hmac_verifies(req.session_cookie, known_default_key):
            alert("session cookie signed by known default SECRET_KEY", req.src_ip, sev=CRIT)
        # (3) source reputation on privileged actions — T4 / T5
        if req.is_privileged_action() and req.src_ip not in admin_src_baseline:
            alert("privileged admin action from unfamiliar source", req.action, req.src_ip, sev=HIGH)

on api_or_ws_request(req):
    if req.auth_uses(leaked_api_or_ws_key) and req.src_ip not in client_baseline:
        alert("auth with CVE-2022-25512 leaked key from new source", req.src_ip, sev=HIGH)

scheduled:
    if fts_ui_version_on_affected_1_9_x_line():    # 1.9.8 or earlier
        alert("FTS-UI on affected 1.9.x line — default forging key in effect", sev=HIGH)
```

**Confounders / false positives:** legitimate admins reconnecting on a long-lived cookie can look like "no preceding login" if the login log has rotated or the detector started mid-session — seed the session table from a warm baseline and treat only sessions born after monitoring began as authoritative. Shared NAT egress, VPN exit changes, and admin travel produce benign new-source hits; tune the source baseline per operator and prefer the cryptographic cookie test, which does not depend on source. The default-key HMAC match is essentially false-positive-free as a *forgery/insecure-config* signal, but on an unpatched server every legitimate admin cookie also verifies under the default key — so on the affected 1.9.x line the meaningful alert is "you are running the insecure default," and forgery itself must be separated by login-causality and source.

## Mitigations / hardening
- **Move off the FTS-UI 1.9.x line / to FreeTAKServer 2.x** to remove the hardcoded `SECRET_KEY` and the API/WS key disclosure; this is the root fix.
- **Rotate `SECRET_KEY` to a strong random per-deployment value** and keep it out of the repo / world-readable config; rotating it instantly invalidates every previously forged cookie. Rotate the REST/WS keys too.
- **Do not expose the FTS-UI or API to untrusted networks** — segment behind a VPN/bastion so the offline-forged cookie still has nowhere to land.
- **Bind sessions to more than an HMAC**: short idle timeouts, server-side session state (so a payload is not self-authorizing), and re-authentication for sensitive actions (cert issuance, user/group edits).
- **Centralize and ship logs off-host** so login-causality detection has a complete, tamper-resistant record; alert on cert-issuance and user/group mutations as first-class events.
- Consider migrating to a more actively hardened civ server (TAK Server, OpenTAKServer) where the session/auth model is not gated on a shipped constant.

## Notes & open questions
- Persistence pairs naturally with [TAK-PER-001](../TAK-PER-001-rogue-cert-issuance/) (Rogue Client-Certificate Issuance) and [TAK-PER-002](../TAK-PER-002-malicious-datapackage-push/) (Malicious Data-Package / Preference Push): the forged admin seat is the *enabler* that mints the durable P1 identities and stages payloads. On FTS it can also chain into [TAK-PER-003](../TAK-PER-003-missionupload-path-traversal/) (Missionupload Path-Traversal to RCE, issue #293) for full host compromise.
- A forged-admin cert mint feeds directly into CoT-plane techniques — once a clean enrolled cert exists, downstream injection (e.g. [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/) Ghost-Unit / Phantom-Track Injection, [TAK-IMP-003](../TAK-IMP-003-affiliation-flip/) Affiliation Flip) carries no client-binding anomaly (T1), which is why catching the takeover *at the management plane* matters more than catching the later CoT.
- Open question: detecting key recovery when an operator *did* change `SECRET_KEY` but it leaked via a P3 file read — the cryptographic cookie test no longer applies, leaving only login-causality and source reputation, which are softer. Whether server-side session pinning can be retrofitted onto FTS-UI without breaking its stateless UI is unresolved.
