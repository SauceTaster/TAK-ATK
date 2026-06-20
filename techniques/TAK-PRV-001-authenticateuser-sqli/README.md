---
id: TAK-PRV-001
title: AuthenticateUser SQL Injection
tactic: Privilege Escalation / Credential Access
status: observed
coverage: both
position: P1
components: [FreeTAKServer-UI, Flask auth route, SQLite user store, REST API, reverse proxy]
civ_tooling: true
tooling: [curl, sqlmap, any HTTP client]
detectability: high
references:
  - "[FreeTAKServer CVE-2022-25506 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2022-25506)"
  - "[FreeTAKServer CVE-2022-25510 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2022-25510)"
  - "[FreeTAKServer issue #293 (path traversal -> RCE)](https://github.com/FreeTAKTeam/FreeTakServer/issues/293)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
---

# TAK-PRV-001 — AuthenticateUser SQL Injection

## Summary
On FreeTAKServer-UI (FTS-UI) `1.9.8` the `/AuthenticateUser` route builds its
SQLite lookup by **string-concatenating** the supplied username/password straight
into the query, so a low-privilege (or unauthenticated) user can inject SQL to
**bypass the login check, enumerate every account, and exfiltrate password and
role columns** (CVE-2022-25506). The payoff is a credential/role dump and an
admin foothold on the COP's control plane: once seated, the adversary can mint or
revoke client certs, edit users and groups, and stage packages. From the
operator's seat the map looks normal — the breach is entirely in the web/auth
tier and shows up only in HTTP and app-log telemetry, which is exactly where this
attack is **loud and high-detectability**.

## Preconditions / Required access
- **Threat-model position P1** is the default: a low-privilege user who can reach
  the FTS-UI auth surface and submit the `/AuthenticateUser` request. No admin
  role is needed — the whole point is to escalate *from* low privilege.
- Where the FTS-UI / auth route is exposed **without** any prior account or
  network restriction (a common hobbyist FTS deployment with the UI bound to a
  reachable interface), this degrades to **P0** — an unauthenticated outsider
  drives it directly, since the injection itself is what bypasses authentication.
- A **vulnerable build**: FreeTAKServer-UI `1.9.8` with the CVE-2022-25506
  concatenated-query `/AuthenticateUser` handler. Hardened servers that use
  parameterized queries (and TAK Server / OpenTAKServer, which do not share this
  code path) are not exploitable, but the *detection* signals below still apply to
  probing attempts against them.
- The injection escalates naturally: dumped admin credentials (or a bypassed
  login) hand the attacker the management console, which on `<= 1.9.8` overlaps
  with the forged-cookie takeover surface (CVE-2022-25510, TAK-PER-004).

## Attack
The trust assumption abused is that **the username/password a client submits to
the login route are inert string values safe to interpolate into a SQL
statement.** The `/AuthenticateUser` handler concatenates the request-supplied
credential fields directly into a SQLite query of roughly the form
`SELECT ... FROM user WHERE username='<u>' AND password='<p>'`. Because the
attacker controls `<u>`/`<p>` and they are not bound to placeholders, a quote
breaks out of the string literal and the rest of the payload is parsed as SQL.

Three abuse modes follow from the same flaw:

1. **Auth bypass.** A tautology such as `' OR '1'='1` (or `admin'--`) makes the
   `WHERE` clause always true / comments out the password check, so the route
   returns a logged-in / authorized response without valid credentials.
2. **Enumeration & exfiltration.** A `UNION SELECT` appended to the injectable
   parameter pulls arbitrary columns — `username`, `password` (hash or, on weak
   builds, plaintext), and `role`/group — out of the user table and into the
   response or an error/oracle channel. This yields the full credential and
   role roster.
3. **Blind / error-based extraction.** Where output is not reflected, a
   boolean-blind (`' AND substr(password,1,1)='a`) or error-based oracle leaks
   data character by character; this is the pattern automated tooling (sqlmap)
   drives, producing characteristic high-volume bursts.

This is *privilege escalation + credential access*, not a CoT-trust attack: it
bypasses the cert<->callsign model entirely by attacking the web auth tier. The
dumped admin credential (or bypassed session) then unlocks the FTS management
plane — cert issuance/revocation, user/group edits, package staging — and chains
into the broader FTS web-tier weaknesses (forged-cookie admin takeover
TAK-PER-004, MissionUpload traversal -> RCE issue #293).

### Illustrative artifact (lab-only, fabricated)
Auth-bypass tautology in the username field against a fabricated lab host. All
values are fake.

```http
POST /AuthenticateUser HTTP/1.1
Host: lab-fts.invalid:5000
Content-Type: application/x-www-form-urlencoded
Content-Length: 54

username=LAB-ALPHA' OR '1'='1' -- &password=irrelevant
```

`UNION`-based dump of the user roster (column count/positions are illustrative,
fabricated):

```http
POST /AuthenticateUser HTTP/1.1
Host: lab-fts.invalid:5000
Content-Type: application/x-www-form-urlencoded

username=x' UNION SELECT username,password,role FROM user-- &password=x
# -> response/oracle leaks fabricated rows like:
#    LAB-ADMIN | $fakehash$LAB | administrator
#    LAB-BRAVO | $fakehash$LAB | user
```

Blind/oracle character extraction (one bit at a time; lab-only):

```http
POST /AuthenticateUser HTTP/1.1
Host: lab-fts.invalid:5000
Content-Type: application/x-www-form-urlencoded

username=x' AND substr((SELECT password FROM user LIMIT 1),1,1)='a'-- &password=x
```

Real exploit/automation strings are omitted by repo policy; runnable lab PoCs
live elsewhere in the repo.

## Observable artifacts
This technique is loud at the HTTP/app layer even while the COP stays clean.
Concrete signals across layers:

- **On the wire / request shape:** `POST` (or `GET`) to `/AuthenticateUser`
  whose `username`/`password` parameters carry SQL meta-characters — single/double
  quotes, `--`, `/*`, `;`, `OR 1=1`, `UNION SELECT`, `substr(`, `sleep(` — or
  their URL/double-encoded forms (`%27`, `%2d%2d`, `%2527`). Genuine credentials
  do not contain SQL syntax, so any such token in these fields is anomalous by
  construction.
- **Abnormal parameter shape:** credential fields that are unusually long, contain
  whitespace-heavy SQL clauses, or repeat near-identical structures with one byte
  changing per request (the signature of blind extraction).
- **App telemetry / SQLite errors:** the FTS-UI app log emitting SQLite/`sqlite3`
  exceptions ("unrecognized token", "near …: syntax error", "incomplete input")
  correlated to `/AuthenticateUser` requests — error-based injection literally
  surfaces in the log.
- **Burst / automation pattern:** a rapid sequence of `/AuthenticateUser` requests
  from one source with systematically varying payloads (sqlmap-style), often a
  non-browser user-agent / non-client JA3 — see the rate/volume and
  network-fingerprinting themes.
- **Outcome signal — anomalous auth success:** a successful-login / authorized
  response to a request whose credentials never matched a real account, or a
  privilege jump (low-priv source suddenly issued an admin session). The
  enumeration variant is followed by **admin actions from the dumped identity**
  (cert issuance, user/group edits) — see TAK-PER-004's control-plane signals.
- **Where bodies are visible:** because the payload often rides in the POST body,
  the highest-fidelity vantage is a **reverse proxy / WAF** that logs request
  bodies, not just the access-log URL line.

## Detection (conceptual)
The CoT-stream themes (T1/T2/T5) do not apply — this is a web-tier attack.
Relevant: input-shape signature at the auth surface, T4 (rate/volume; sqlmap
bursts), T9 (non-client UA/JA3), and T1 (app identity-binding). The core
logic has two legs that should each fire and ideally correlate:

1. **Request leg (catch the attempt):** inspect every `/AuthenticateUser` request
   — ideally at a body-visible reverse proxy — and alert when `username`/`password`
   contains SQL meta-characters or injection keywords (raw or encoded), is
   abnormally long, or arrives as part of a high-rate varying-payload burst from
   one source. This is a deterministic, high-precision signature.
2. **Outcome leg (catch the success / novel variants):** watch the FTS-UI app log
   for SQLite parser errors tied to the route, and flag any **authorized response
   whose credentials cannot be reconciled to a real account** (login causality —
   borrow TAK-PER-004's session-provenance check). The error-log and
   anomalous-success legs catch payloads the signature missed.

```text
# pseudocode — runs over proxy/app access log (bodies visible) + FTS-UI app log

AUTH_ROUTE = "/AuthenticateUser"
SQLI_TOKENS = ["'", "\"", "--", "/*", ";", " or ", " union ", " select ",
               "substr(", "sleep(", "1=1", "%27", "%2d%2d", "%2527"]
MAX_CRED_LEN = 64          # baseline genuine username/password length
BURST_N, BURST_WIN = 20, 60s

for each http_request R where R.path == AUTH_ROUTE:
    u = decode_all(R.param("username")); p = decode_all(R.param("password"))
    blob = lower(u + " " + p)
    sig  = any(tok in blob for tok in SQLI_TOKENS) \
        or len(u) > MAX_CRED_LEN or len(p) > MAX_CRED_LEN
    if sig:
        raise alert("authenticateuser-sqli-attempt",
                    src=R.src_ip, ua=R.user_agent, u=u, sev=HIGH)
    # --- rate / automation leg ---
    if count(AUTH_ROUTE requests from R.src_ip within BURST_WIN) > BURST_N:
        raise alert("authenticateuser-burst (sqlmap-style)", src=R.src_ip)

# --- outcome leg: app-log SQLite errors + unearned auth ---
for each log_line L in fts_ui_app_log:
    if L.matches(/sqlite3|unrecognized token|syntax error near/) \
       and near_request(L.ts, AUTH_ROUTE, window=2s):
        raise alert("sqlite-error-on-auth-route", line=L, sev=HIGH)

on authorized_response(R):                      # login causality
    if not credentials_match_real_account(R.submitted_user, R.submitted_pass):
        raise alert("auth success with no matching account — likely bypass",
                    src=R.src_ip, sev=CRIT)
```

**Confounders / false positives:** users legitimately *can* put quotes or the word
"select" in a password, and password managers generate long high-entropy strings —
so the credential-length and lone-quote heuristics need a per-deployment baseline
and should weight multi-token / keyword combinations over single characters.
Vulnerability scanners, pentests, and your own monitoring may replay SQLi strings
harmlessly; treat the **app-log SQLite error** and the **unearned-auth-success**
outcome legs as the high-confidence triggers and the request-leg signature as the
early-warning indicator. Body-blind vantage points (plain access logs that drop
POST bodies) will miss the payload entirely — instrument at a proxy that sees
bodies, or the request leg silently fails.

## Mitigations / hardening
- **Patch the server.** This is a fixed vulnerability; run a FreeTAKServer-UI
  build past CVE-2022-25506, or use TAK Server / OpenTAKServer, which do not share
  this auth code path.
- **Parameterize every query.** The `/AuthenticateUser` handler (and all DB
  access) must use bound placeholders / prepared statements — never concatenate
  request input into SQL. This eliminates the class outright.
- **Validate and bound credential input.** Reject control characters and absurd
  lengths at the edge; do not echo DB errors to the client (kill the error-based
  oracle) and log them server-side instead.
- **Do not expose the auth surface to untrusted networks.** Segment FTS-UI behind
  a VPN/bastion and front it with a WAF/reverse proxy that inspects bodies, so
  injection attempts are blocked and logged before they reach the app.
- **Store credentials safely and rotate after exposure.** Salted password hashing
  (never plaintext) limits the blast radius of a dump; assume any credential
  reachable by this route is compromised on a vulnerable build and rotate it,
  along with derived certs/sessions.
- **Monitor as above** — ship the proxy/app logs to the SIEM; alert on injection
  signatures, SQLite parse errors on the route, sqlmap-style bursts, and any
  authorized response that no real account earned.

## Notes & open questions
- This is a **web-tier privilege-escalation / credential-access primitive**, not a
  CoT-trust attack: it bypasses the cert<->callsign model by attacking the FTS-UI
  login handler. It is part of the same FTS web-surface cluster as the
  forged-cookie admin takeover
  [TAK-PER-004](../TAK-PER-004-forged-cookie-admin-takeover/README.md)
  (CVE-2022-25510) and the MissionUpload traversal -> RCE
  [TAK-PER-003](../TAK-PER-003-missionupload-path-traversal/README.md)
  (issue #293); a credential/role dump here feeds straight into that admin seat.
- Once it yields admin / a dumped cert-issuing identity, the attacker can mint a
  clean enrolled P1 cert and pivot to CoT-plane techniques — ghost-unit injection
  [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/README.md) and affiliation
  flips [TAK-IMP-003](../TAK-IMP-003-affiliation-flip/README.md) — carrying **no**
  client-binding anomaly (T1), which is why catching the breach at the web/auth
  tier matters more than catching the later CoT.
- It also relates to the exposed-server surface mapped in
  [TAK-DIS-002](../TAK-DIS-002-exposed-server-datapackage-discovery/README.md):
  the same reachable FTS HTTP ports that leak data packages expose this auth route.
- Open question: a build-agnostic detector that proves "every authorized session
  traces to a credential that actually matched the user store" would turn the
  unearned-auth-success leg into a server-side invariant rather than a SIEM
  heuristic — a candidate upstream contribution to civilian TAK web tiers.
