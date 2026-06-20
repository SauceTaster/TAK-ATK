---
id: TAK-PER-006
title: User Group ACL Manipulation
tactic: Persistence
status: theoretical
coverage: both
position: P3
components: [tak-server, opentakserver, coreconfig, usermanager, admin-ui, marti, db]
civ_tooling: true
tooling: [UserManager.jar, TAK-Server-Admin-UI, CoreConfig.xml, postgres, auditd]
detectability: medium
references:
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[OpenTAKServer security/Marti docs](https://docs.opentakserver.io/security.html)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
---
# TAK-PER-006 — User Group ACL Manipulation

## Summary
A principal with a server foothold rewrites the authorization layer so that a chosen client cert silently gains read/write access to high-visibility data groups it never legitimately held — or is promoted to administrator. After the change, an attacker-controlled EUD that previously saw only its own group's COP now receives every PLI, marker, and GeoChat in the widened groups, and can write into them, with no CoT-level anomaly to betray the new reach. Because TAK group membership and roles are server-side state, the expanded access **persists across reconnects, cert re-enrollment, and server restarts**, making this a durable persistence and access-broadening primitive rather than a one-shot injection.

## Preconditions / Required access
- **Server foothold (P3):** shell/file access on the TAK Server (or OpenTAKServer) host, or admin-equivalent access to the Admin UI / Marti admin API. This is the trust boundary being abused: authorization decisions are made entirely server-side from `CoreConfig.xml`, the user/group store, and the cert truststore — none of which the CoT stream can attest to.
- Ability to run the bundled `UserManager.jar` (file-based auth) **or** write to `CoreConfig.xml` **or** issue privileged Admin-UI / DB writes (OpenTAKServer keeps users/roles/groups in its relational store).
- No valid CoT-layer trust is needed; the attacker manipulates the layer that *grants* trust, so the change is invisible to the mutual-TLS handshake (the cert still authenticates the same CN — only what that CN is *allowed to see* changed).

## Attack
TAK authorization rests on three server-side bindings that the assume-breach attacker can rewrite:

1. **Role grant.** Promote a principal to administrator (`certmod -A <cert>` / `usermod` with admin flag in file auth; an `<auth>`/`role=ROLE_ADMIN`-equivalent in `CoreConfig.xml`; or an inserted `ROLE_ADMIN` row in the OpenTAKServer DB). Admin implies broad data visibility plus the ability to make *further* ACL edits — a self-sustaining foothold.
2. **Group membership.** Add the target cert to high-visibility groups (`certmod -g <GROUP> <cert>`, Admin-UI group assignment, or a `group_membership` insert). The EUD now joins those groups' subscription fan-out on next connect.
3. **Filter-group direction.** Flip a group's `IN`/`OUT` direction (or `filtergroup` mapping) in `CoreConfig.xml`. A group set to `OUT`-only means the EUD *publishes* but does not *receive*; flipping to `IN`/both makes the EUD a silent **sink** that vacuums the group's entire COP. The inverse (forcing `OUT`) can be used to broaden where an injected track propagates.

The abused trust assumption is that **group/role state is authoritative and rarely changes**, so downstream brokering blindly honors it. There is no per-message re-attestation: once the subscription fan-out is computed from the new ACL, every subsequent CoT event flows accordingly. Critically, `uid`/`callsign`/`type`/`position` in CoT remain sender-asserted and unbound to the cert (see [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/)), so widening *who can assert into a group* compounds with spoofing primitives.

### Illustrative artifact (lab-only, fabricated)
File-auth path (fabricated cert CN / group):
```text
# adds fake cert to a high-visibility group and grants admin (lab values only)
java -jar UserManager.jar certmod -g OPS-OVERWATCH ghost-1138.pem
java -jar UserManager.jar certmod -A ghost-1138.pem
```
CoreConfig.xml filter-group direction flip (fabricated):
```xml
<!-- BEFORE: EUD publishes into the group but cannot read it back -->
<filter>
  <flowtag/>
  <streamingbroker/>
</filter>
<auth>
  <File location="UserAuthenticationFile.xml"/>
</auth>
<!-- group OUT-only -> changed to bidirectional, turning the EUD into a sink -->
<groups>
  <group name="OPS-OVERWATCH" direction="OUT"/>   <!-- was OUT -->
  <group name="OPS-OVERWATCH" direction="BOTH"/>   <!-- now reads everything -->
</groups>
```
Admin-UI / Marti admin request shape (fabricated host, defanged):
```http
POST /Marti/api/groups/update HTTP/1.1
Host: lab-takserver.invalid:8443
Cookie: <admin-session>
Content-Type: application/json

{"cert":"ghost-1138","groups":["OPS-OVERWATCH"],"direction":"BOTH","role":"ROLE_ADMIN"}
```

## Observable artifacts
- **Host process execution:** invocation of `UserManager.jar` (`java -jar .../UserManager.jar certmod|usermod ...`) — a rare, high-signal event on a steady-state server. Command-line args carry the `-A` / `-g` flags and target cert.
- **Config drift:** changes to `CoreConfig.xml` `<groups>`/`<filter>`/`<auth>` blocks and to `UserAuthenticationFile.xml`; timestamp/inode/hash deltas under the TAK config and cert directories. FIM-class signal (see detection theme **T7** mission/config/package change).
- **DB writes (OpenTAKServer):** new rows granting `ROLE_ADMIN`, inserts into group-membership/EUD-group association tables, direction-column updates — especially writes **not** correlated to a normal enrollment/registration flow.
- **API/audit telemetry:** `takserver-api.log` entries for group/user/role mutation endpoints; Admin-UI session performing user/group edits, *particularly from a cert/CN that only just acquired admin*. A `marti_data_access_audit_log` that is **silently disabled** around the change is itself an anti-forensics signal.
- **Behavioral after-effect (cross-source):** a previously read-quiet cert's **subscription fan-out and inbound CoT volume jump** — its read/write ratio inverts (was write-mostly, becomes read-heavy) the first time it reconnects post-edit. This couples the host-level change to an on-wire signature (detection theme **T4** rate/volume).

## Detection (conceptual)
Detection treats the **authorization store as a monitored asset** and correlates host/config/DB mutations with the downstream change in a cert's data reach. No single layer is sufficient: the CoT stream looks normal, so the signal lives in (a) who edited the ACL and (b) the behavioral discontinuity it produces.

```pseudo
# 1) Host + config layer: privileged ACL mutation
on process_exec(p):
    if basename(p.exe) == "java" and "UserManager.jar" in p.argv:
        if any(flag in p.argv for flag in ["-A", "certmod", "usermod"]):
            raise("priv-acl: UserManager invocation", actor=p.user, args=p.argv)

on file_change(f):                       # FIM theme T7
    if f.path in {CoreConfig.xml, UserAuthenticationFile.xml} or f.path under cert_dir:
        diff = structural_diff(f.prev, f.curr)
        if diff.touches(<groups>|<auth>|filtergroup|direction|role):
            raise("config-drift: authorization edit", diff)

# 2) DB layer: role/group grants out of band
on db_write(w):
    if w.table in {roles, group_membership, eud_groups} and w.op in {INSERT, UPDATE}:
        if not correlated_with(recent_enrollment_flow(w.principal)):
            raise("acl-grant out-of-band", w)
    if grants_role(w, "ROLE_ADMIN"):
        raise("new admin grant", w.principal)

# 3) Behavioral confirmation: reach discontinuity per cert  (themes T1,T4)
on cot_event(e):
    cn = tls_session(e).cert_cn
    update reach_profile[cn]            # set of groups/uids it reads+writes
    if reach_profile[cn].groups - baseline_groups[cn] != {}:        # newly visible groups
        if read_write_ratio(cn).inverted_since(baseline):
            raise("reach-expansion: cert now reading new groups", cn, delta)
```

Tie (1)/(2) to (3): a privileged ACL edit that is **followed by** a cert's reach expansion is a high-confidence chain. Reference the flagship **T1** cert/identity binding theme — here the binding *itself* is being rewritten, so the detector must baseline each CN's historically-owned group set and alarm when the server-side grant diverges from it. Also fold in **anti-forensics**: an audit-log disable event near the edit raises severity.

**Confounders / false positives:** legitimate administration generates the same primitives — onboarding a new operator, reorganizing exercise groups, role rotation, or a sanctioned bulk re-enrollment will fire host/config/DB rules and produce reach expansion. Maintenance windows, automation/IaC that templates `CoreConfig.xml`, and OpenTAKServer's own registration flow are routine. Suppress against a change-ticket / approved-admin allowlist and a known-maintenance calendar; treat edits from *freshly-promoted* certs, off-hours edits, and audit-log-disable adjacency as the discriminating high-signal subset.

## Mitigations / hardening
- **Least privilege + separation of duties:** restrict who can run `UserManager.jar` and reach the Admin UI / Marti admin endpoints; keep `ROLE_ADMIN` membership tiny and reviewed.
- **FIM + immutability:** file-integrity monitoring on `CoreConfig.xml`, `UserAuthenticationFile.xml`, the cert/truststore dirs; store config in version control / IaC so any out-of-band edit is a detectable drift.
- **Tamper-evident auditing:** ship `takserver-api.log` and the `marti_data_access_audit_log` off-host in real time; alarm if the audit log is disabled or stops. Forward DB write-ahead/audit for role and group tables.
- **Periodic ACL reconciliation:** snapshot the effective cert→group→role map and diff on a schedule; alert on any membership/role/direction change not tied to an approved request.
- **Harden the foothold itself:** since this technique presumes P3, the strongest control is preventing/detecting server compromise (patching, host EDR, restricting `8443`/`8446` admin surfaces).

## Notes & open questions
- Relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID Hijack / Position Overwrite — sender-asserted uid/callsign/group not bound to cert) — ACL widening multiplies the blast radius of any spoofing primitive. Compounds with rate/volume techniques once the cert becomes a sink.
- Pairs with anti-forensics work on the `marti_data_access_audit_log`; a dedicated technique for audit-log disablement would strengthen the chain.
- Open question: can the **behavioral** discriminator (reach discontinuity per CN) be made robust enough to stand alone when host/DB telemetry is unavailable (e.g. defender only has the CoT stream + cert sessions)? Distinguishing a legitimate group reorg from malicious widening from on-wire signal alone is unsolved.
- FreeTAKServer's weaker auth surface (see [the FreeTAKServer CVE cluster](../../docs/PRIOR-ART.md)) may permit reaching this state from a lower position than P3; worth a separate variant page.
