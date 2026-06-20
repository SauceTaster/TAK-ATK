---
id: TAK-PER-003
title: Missionupload Path Traversal
tactic: Persistence
status: observed
coverage: both
position: P1
components:
  - FreeTAKServer (REST / mission-upload)
  - Marti sync API (HTTP 8080)
  - Flask webroot / templates
  - data-package store
civ_tooling: true
tooling:
  - curl
  - any HTTP client
  - pytak (for the CoT-stream pivot)
detectability: high
references:
  - "[FreeTAKServer issue #293 (path traversal -> RCE)](https://github.com/FreeTAKTeam/FreeTakServer/issues/293)"
  - "[FreeTAKServer CVE-2022-25511 path traversal -> RCE (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2022-25511)"
  - "[FreeTAKServer CVE-2022-2550x..2551x cluster (prior art)](../../docs/PRIOR-ART.md)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
---

# TAK-PER-003 — Missionupload Path Traversal

## Summary
An adversary who can reach the mission/data-package upload endpoint can write a
file of their choosing **outside** the intended upload directory by smuggling
`../` into the package hash or filename. On vulnerable FreeTAKServer builds this
lets them drop a Python/Flask template or static asset into the webroot and
obtain a **web shell / remote code execution** — a durable foothold that
outlives any single CoT session and converts a P1 client (or even an exposed
anonymous endpoint) into a P3 server foothold. From the operator's seat the COP
looks normal; the compromise lives in the filesystem and the server process, not
on the map, so the only traces are in HTTP telemetry and file-integrity state.

## Preconditions / Required access
- **Threat-model position P1** (valid enrolled client) is the default assumption:
  the attacker speaks to the Marti/REST upload surface as a legitimate client. No
  special role or mission-owner privilege is required — ordinary upload rights are
  enough.
- Where the mission-upload / `Marti/sync` HTTP surface is reachable **without** a
  client cert (the cleartext `8080` connector, or FreeTAKServer's REST/UI ports
  left open), this degrades to **P0** — an unauthenticated outsider can drive it.
  That is the worst case and is common on hobbyist FreeTAKServer deployments.
- A **vulnerable server build**: FreeTAKServer with the issue #293 / CVE-2022-25511
  path-traversal in the file-receiving handler is the canonical target.
  Hardened TAK Server / OpenTAKServer that canonicalize and sandbox upload paths
  are not exploitable this way, but the *detection* signals below still apply to
  probing attempts against them.

## Attack
The trust assumption abused is that **the hash/filename a client supplies for an
uploaded package is an opaque, server-controlled identifier and is safe to
concatenate into a storage path.** The mission/data-sync upload flow takes a
client-supplied package `hash` (and/or filename) and uses it to build the
on-disk path where the package bytes are written. When the handler concatenates
that value without canonicalizing and confining it to the upload root, a value
like `../../../../<webroot>/templates/shell.html` makes the write escape the
upload directory.

Because FreeTAKServer renders Flask templates from a known directory and serves a
Python-backed web UI, a file written into the template/static path is not inert
data — it is **executed or rendered by the server**, yielding code execution
(server-side template injection / web-shell semantics). The result is persistence
that is independent of the CoT trust model entirely: it does not forge a CoT
event, does not need the client cert to keep working, and survives client
disconnects and even service restarts (the dropped file stays on disk).

Mechanically the steps are:

1. **POST a mission/data package** to the sync upload endpoint
   (`/Marti/sync/missionupload`, or the FreeTAKServer file-upload route),
   supplying a traversal sequence in the `hash` and/or filename parameter.
2. The handler joins the attacker value onto the upload root **without
   canonicalization**, so the write lands in the Flask `templates/` (or static
   webroot) directory instead of the package store.
3. **Fetch the planted file** over HTTP — rendering it executes the embedded
   payload (RCE), or the planted route serves a web shell for arbitrary command
   execution.

Variants worth flagging for detection: URL-encoded (`%2e%2e%2f`) or
double-encoded traversal, backslash traversal on mixed platforms, and **absolute
paths** in the hash/filename (which some naive joins honor outright). The same
class also enables arbitrary-file *read* (traversal on the download/`content`
side), but the persistence payoff is the *write*-to-webroot case.

### Illustrative artifact (lab-only, fabricated)
Traversal in the package `hash` to escape the upload root into the Flask template
directory, against a fabricated lab host. All values are fake.

```http
POST /Marti/sync/missionupload?hash=..%2f..%2f..%2f..%2fwebroot%2ftemplates%2fLAB-GHOST.html&filename=LAB-GHOST.html HTTP/1.1
Host: lab-tak.invalid:8080
Content-Type: application/octet-stream
Content-Length: 61

{{ "PLANTED-BY-LAB-ALPHA :: traversal write reached templates/" }}
```
```http
GET /LAB-GHOST.html HTTP/1.1
Host: lab-tak.invalid:8080
# -> 200 OK ; server renders the planted template (RCE / web-shell semantics).
#    Real-world payload omitted by repo policy; lab PoCs live elsewhere.
```

Absolute-path variant (some joins honor it directly, no `../` needed):

```http
POST /Marti/sync/missionupload?hash=/opt/fts/webroot/templates/LAB-GHOST.html HTTP/1.1
Host: lab-tak.invalid:8080
# -> 201 Created at an attacker-chosen absolute path (fabricated).
```

## Observable artifacts
This technique is loud in HTTP telemetry and on the filesystem even while the COP
stays clean. Concrete signals across layers:

- **On the wire / request shape:** a `POST` (or PUT) to `Marti/sync/missionupload`
  / the FreeTAKServer upload route whose `hash` or `filename` parameter contains
  `../`, `..\`, percent-encoded `%2e%2e%2f` / double-encoded `%252e`, or a
  **leading `/`** (absolute path). Genuine package hashes are fixed-width hex
  digests (e.g. SHA-256); anything with path separators or non-hex characters in
  the hash position is anomalous by construction.
- **Server telemetry:** `takserver-api.log` / FreeTAKServer's request log entries
  for the upload endpoint carrying the traversal payload, often **anonymous or
  off-roster** (no cert CN), frequently over cleartext `8080`. A
  `marti_data_access_audit_log` write whose stored path resolves **outside** the
  configured package store is a high-fidelity signal; the audit log being
  silently disabled around the event is itself an anti-forensics tell.
- **Filesystem (the persistence itself):** a **new or modified file** appearing in
  the Flask `templates/`, static webroot, plugin, or any non-upload directory —
  timestamps that correlate with the suspicious POST. This is classic
  file-integrity-monitoring (FIM) territory and is the durable artifact.
- **Cross-source correlation:** an upload POST immediately followed by a `GET` of a
  newly-existing path under the webroot from the **same source IP** (plant → fetch
  → execute), and/or the server process subsequently spawning child processes
  (shell, interpreter) it never normally spawns.
- **Read/write asymmetry:** the source is *writing* to the sync surface rather than
  the read-heavy pattern of a normal client refresh — see the rate/volume theme.

## Detection (conceptual)
Detection theme: primarily **T7 mission/config/package change detection** (FIM on
template/webroot/plugin dirs and on the package store) combined with request-level
input validation on the sync surface, assisted by **T1 cert<->identity binding**
(anonymous/off-roster uploads), **T4 rate/volume — read/write asymmetry**, and
**T9 network/transport fingerprinting** (non-client UA/JA3 driving the upload).
The core logic has two independent legs that should *each* fire and ideally
correlate:

1. **Request leg (catch the attempt):** inspect every upload request and reject /
   alert when the `hash` or `filename` is not a clean digest/safe basename — i.e.
   it contains path separators, traversal sequences (raw or encoded), or is
   absolute. This is a deterministic, high-precision signature.
2. **Outcome leg (catch the success / catch novel variants):** FIM the webroot,
   `templates/`, static and plugin directories and the upload root; alert on any
   file created/modified outside the package store, then correlate to the nearest
   preceding upload request and any subsequent GET of that path.

```text
# pseudocode — runs over api/upload access log + a FIM feed

UPLOAD_ENDPOINTS = { "/Marti/sync/missionupload", "<fts upload route>" }
SAFE_HASH  = /^[A-Fa-f0-9]{32,128}$/          # fixed-width hex digest only
TRAVERSAL  = ["../", "..\\", "%2e%2e", "%252e", "..%2f", "..%5c"]
PKG_STORE  = canonical(config.upload_root)     # the ONLY dir uploads may write

# --- request leg ---
for each http_request R in api_access_log where R.path in UPLOAD_ENDPOINTS:
    h = R.param("hash"); f = R.param("filename")
    bad = (h and not matches(h, SAFE_HASH)) \
       or any(seq in lower(decode_all(h or "")) for seq in TRAVERSAL) \
       or any(seq in lower(decode_all(f or "")) for seq in TRAVERSAL) \
       or is_absolute(decode_all(h or "")) or is_absolute(decode_all(f or ""))
    if bad:
        raise alert("missionupload-traversal-attempt",
                    src=R.src_ip, cn=R.cert_cn or "ANON",
                    hash=h, filename=f, scheme=R.scheme)

# --- outcome leg (FIM) ---
for each fs_event E in fim_feed:               # webroot/templates/static/plugins + PKG_STORE
    if E.op in {CREATE, MODIFY} and not under(canonical(E.path), PKG_STORE):
        near = nearest_upload_request(before=E.ts, window=30s)
        raise alert("webroot-write-outside-pkgstore", path=E.path,
                    correlated_request=near)

# --- correlation: plant -> fetch -> (optional) exec ---
if alert("webroot-write-outside-pkgstore") followed_by
   GET(path=E.path, same_src_ip, window=5m):
        escalate("plant-and-fetch — likely web shell / RCE")
if server_process spawns {sh, bash, python, cmd} not in baseline:
        escalate("server-side code execution")
```

**Confounders / false positives:** legitimate plugin installs, mission imports,
and admin maintenance do write files outside the package store, so FIM on the
webroot/plugin dirs needs an allow-list of approved change windows and
deploy tooling. Some clients submit non-SHA filenames; baseline the genuine
hash/filename format for your build before enabling the strict-digest rule. CDN /
health-check probes and your own scanners may replay traversal strings
harmlessly — treat the *write outside the package store* (outcome leg) as the
high-confidence trigger and the request-leg signature as the early-warning /
attempt indicator.

## Mitigations / hardening
- **Patch the server.** This is a fixed vulnerability class; run a FreeTAKServer
  build past the issue #293 / CVE-2022-25511, or use TAK
  Server / OpenTAKServer builds that canonicalize and sandbox upload paths.
- **Canonicalize and confine writes.** The upload handler must reduce the final
  path (resolve `..`, decode once, reject re-encoding) and verify it is a strict
  child of the package-store root before writing; reject absolute paths and any
  path separators in the hash/filename.
- **Never derive a storage path from a client-supplied hash/name.** Store under a
  server-generated identifier and keep the client-asserted name as metadata only.
- **Do not expose the upload surface anonymously.** Require the mutual-TLS client
  cert for every `/Marti/sync/*` write; never leave cleartext `8080` reachable off
  loopback. Run the server as a low-privilege user with a **read-only webroot /
  templates** directory so a stray write cannot become executable content.
- **Monitor as above** — ship the upload/api logs and a FIM feed for the
  webroot/template/plugin/package-store dirs to the SIEM; alert on traversal
  signatures and on any write outside the package store, and keep
  `marti_data_access_audit_log` enabled and watched for being disabled.

## Notes & open questions
- This is a **server-foothold persistence primitive**, not a CoT-trust attack: it
  bypasses the cert<->callsign model entirely by attacking the HTTP file-handling
  layer. It is the natural escalation of the same exposed HTTP surface mapped in
  [TAK-DIS-002](../TAK-DIS-002-exposed-server-datapackage-discovery/README.md)
  (exposed-server data-package discovery), and complements the package-delivery
  persistence in [TAK-PER-002](../TAK-PER-002-malicious-datapackage-push/README.md)
  and the cert-issuance persistence in
  [TAK-PER-001](../TAK-PER-001-rogue-cert-issuance/README.md).
- Once it yields a P3 foothold it can disable auditing (the
  `marti_data_access_audit_log` anti-forensics signal), tamper with
  `CoreConfig.xml`/truststores (mission/config change-detection theme), and inject
  CoT with full server authority — a force-multiplier for impersonation and
  force-delete techniques.
- Open question: a generic, build-agnostic library that asserts "every byte
  written by an upload handler resolves under the package root" would turn the
  outcome-leg detector into a server-side invariant rather than a SIEM rule —
  candidate for an upstream contribution to civilian TAK servers.
