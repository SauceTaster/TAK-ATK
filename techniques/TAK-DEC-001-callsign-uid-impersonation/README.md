---
id: TAK-DEC-001
title: Callsign / UID / Group Impersonation
tactic: Deception / Collection
status: poc
coverage: both
position: P1
components:
  - CoT stream (TCP/TLS 8089)
  - CoT event uid
  - detail/contact callsign
  - detail/__group (name, role)
  - detail/takv device fingerprint
  - TAK Server SSL listener (cert CN binding)
  - All subscribed EUDs (COP)
civ_tooling: true
tooling:
  - pytak
  - takproto
  - node-CoT
  - any mTLS CoT client
detectability: medium
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[Stevenson et al., Cursor on Target sensor network (PMC3615829)](https://pmc.ncbi.nlm.nih.gov/articles/PMC3615829/)"
  - "[ADS-B/AIS/GNSS spoof-detection ML (arXiv 1904.09969)](https://arxiv.org/pdf/1904.09969)"
---

# TAK-DEC-001 — Callsign / UID / Group Impersonation

## Summary
An operator's *identity* appears on the Common Operating Picture saying or doing
things that operator never did: their callsign authors a GeoChat, their
self-marker `uid` reports a position or status, or their `__group` membership is
claimed by a track they don't own. The adversary emits schema-valid CoT carrying
**another operator's `uid`, callsign, or group** from their own legitimate
session. The root cause is the central identity weakness of the data model: TAK
Server binds the client certificate CN to *channel/group membership* but **never
to per-event `uid`/callsign/`__group` ownership**. Every persona on the map is
sender-asserted, so any authenticated insider can wear anyone else's identity —
this is the primitive that position-overwrite, ghost-injection, affiliation-flip
and forced-delete all build on.

## Preconditions / Required access
- **Valid enrolled client certificate (P1).** Any legitimate EUD cert that opens
  the mutual-TLS CoT stream on `8089` and is permitted to publish into the same
  group/channel as the victim. No special role, no mission ownership, no admin —
  a lost/stolen device, a malicious team member, or a re-used enrollment package
  is sufficient.
- **Knowledge of the target identity.** The victim `uid`, `callsign`, and
  `__group` are not secret: they are broadcast in every PLI and GeoChat the victim
  sends (any co-channel subscriber reads them off the stream,
  [TAK-COL-001](../TAK-COL-001-passive-cop-subscription/README.md)) and are
  harvestable via Marti enumeration
  ([TAK-DIS-001](../TAK-DIS-001-unauth-marti-enumeration/README.md)).
- The mesh/multicast variant (UDP `239.2.3.1:6969`) drops the cert requirement
  entirely (P0 on the local segment) since mesh SA is unauthenticated; the
  server-routed P1 case described here is the one that reaches the whole COP.

## Attack
The trust assumption abused is the foundation of the CoT model:
**`uid`, `callsign`, and `__group` are sender-asserted strings carried inside the
event/detail and are NOT bound to the X.509 client certificate.** The cert
authenticates the *connection* and gates *which channels/groups* it may read and
write; it does **not** constrain *which identities* a connection may speak for.
The server accepts any well-formed event from any authenticated stream and routes
it by group, filing self-marker state by `uid` (last-write-wins) and delivering
GeoChat by `contact`/`marti/dest` callsign.

Impersonation is therefore just *publishing as someone else*. Three overlapping
flavours of the same primitive:

- **Self-marker `uid` impersonation.** Reuse the victim's `uid` so the server's
  position/status store treats your event as that operator's. You author their
  presence: position, `status/battery`, `track`, or a status flip. (Position
  overwrite specifically is detailed in
  [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/README.md); here the
  emphasis is identity rather than location.)
- **Callsign impersonation.** Set `detail/contact/@callsign` (and optionally
  `__chat/@senderCallsign`) to the victim's callsign so chat, remarks, or markers
  appear authored *by them*. Targeted GeoChat via `marti/dest/@callsign` lets the
  adversary inject a private-looking message that the COP attributes to the
  victim — social-engineering and false-order potential ("LAB-ALPHA: fall back to
  grid X").
- **Group/`__group` impersonation.** Assert a `__group/@name` and `@role` the
  attacker's cert is not actually scoped to, claiming team membership or a
  privileged role (e.g. `Team Lead`) to lend a forged entity authority or to slip
  it into a channel view.

Because CN equals callsign by convention, the only thing standing between an
attacker and any persona is a string they fully control. The event is
schema-valid and arrives over a trusted mTLS session, so neither the server nor
the receiving EUDs reject it. A single shot impersonates for one event;
re-emitting on a cadence faster than the victim's PLI sustains the stolen persona.

### Illustrative artifact (lab-only, fabricated)
```xml
<!-- Sent from the ATTACKER's own valid cert (CN=LAB-BRAVO) on 8089, wearing the
     VICTIM's identity: uid GHOST-1138, callsign LAB-ALPHA, group LAB-CELL-1.
     A GeoChat targeted at the team, attributed to the victim. All values fake. -->
<event version="2.0"
       uid="GHOST-1138.CHAT.0001"
       type="b-t-f"
       how="h-e"
       time="2026-06-20T14:05:00.000Z"
       start="2026-06-20T14:05:00.000Z"
       stale="2026-06-20T14:10:00.000Z">
  <point lat="12.3456" lon="-98.7654" hae="135.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <contact callsign="LAB-ALPHA"/>
    <__group name="LAB-CELL-1" role="Team Lead"/>
    <__chat senderCallsign="LAB-ALPHA" chatroom="LAB-CELL-1" id="LAB-CELL-1">
      <chatgrp uid0="GHOST-1138" uid1="LAB-CELL-1" id="LAB-CELL-1"/>
    </__chat>
    <marti><dest callsign="LAB-CELL-1"/></marti>
    <remarks source="GHOST-1138">fall back to grid 12.3456/-98.7654</remarks>
    <takv device="ANDROID-deadbeef" platform="ATAK-CIV" version="5.x"/>
  </detail>
</event>
```
The forged event is authored by `LAB-BRAVO`'s cert but every field of the persona
— `uid`, callsign, group, sender — belongs to `LAB-ALPHA`. The COP and the
team-chat history attribute the false order to the victim.

## Observable artifacts
Impersonation is *invisible on the map but loud on the wire* — the COP shows one
coherent (false) persona, but the server saw the wrong cert author it. Concrete
signals:

- **Cert / persona split (flagship signal).** The TAK Server SSL listener logs
  each connection's cert DN/serial/CN and source IP. Persisted CoT
  (`takserver-messaging.log`, `takserver-api.log`, or OpenTAKServer `cot`/`euds`
  tables) can be joined to that session. The forged event carries the victim's
  `uid`/callsign/`__group` but is bound to the **attacker's** cert CN/serial,
  while the victim's genuine history is bound to the **victim's** cert. CN does
  not equal the asserted callsign.
- **Two certs / two sessions for one `uid` concurrently.** During a sustained
  impersonation the victim and attacker are both connected and both publishing the
  same `uid` — two live SSL sessions (two source IPs / two CNs) claiming one
  identity at once. This is the lowest-FP signal.
- **`takv` device-fingerprint churn for a `uid`.** A stable `uid` whose
  `takv/@device`, `@platform`, or `@version` suddenly changes (genuine
  `ANDROID-deadbeef`/`ATAK-CIV` vs. the attacker's host) — one persona, two
  devices.
- **Group/role escalation on a stable identity.** A `uid`/callsign that historically
  reported `__group/@role=Team Member` suddenly asserting `Team Lead`, or a
  `__group/@name` the owning cert is not provisioned for.
- **GeoChat authorship anomalies.** `__chat/@senderCallsign` or `remarks/@source`
  that mismatch the publishing cert CN; `marti/dest` targeting from a persona that
  doesn't own it.
- **Transport fingerprint.** The attacker's client is often
  `pytak`/`takproto`/`node-CoT` rather than ATAK/iTAK/WinTAK, distinguishable by
  JA3 on `8089` and by protobuf framing (`0xbf`) or detail-ordering quirks.

## Detection (conceptual)
Detection theme: this is **the** canonical case for **T1 (cert<->callsign/UID/group
binding)** — the flagship control of the whole repo. Join every CoT event to its
TLS cert session and alert when the asserted `uid`, `contact` callsign, or
`__group` falls outside the set historically/enrolled-owned by that cert CN
(CN==callsign by convention, so a CN/persona divergence is the tell). The
strongest, lowest-FP trigger is **two distinct certs (or two concurrent sessions)
asserting one `uid`**. Reinforce with **takv device-fingerprint churn for a `uid`**,
**T5 (type/affiliation/role anomalies)** (group/role escalation on a stable
identity), and **T9 (transport fingerprinting)** (genuine-client JA3 vs. injector)
as corroborators.

```text
# pseudocode — joins SSL-listener sessions to persisted cotEvent rows
# uses a learned/provisioned binding: uid|callsign|group -> owning cert (CN/serial)
# plus a fingerprint history: uid -> {takv.device, platform}

for each accepted cot_event E:
    sess  = ssl_session_for(E.connection)          # cert CN, serial, src_ip, t
    owner = identity_binding.get(E.uid)            # enrolled owner of this uid

    # T1 flagship: cert <-> persona binding violation
    if owner is not None and sess.cert_serial != owner.cert_serial \
       and E.uid not in sess.delegated_uids:
        raise alert("impersonation-cert-mismatch",
                    uid=E.uid, callsign=E.callsign,
                    seen_cn=sess.cert_cn, owner_cn=owner.cert_cn,
                    src_ip=sess.src_ip)

    # convention check: CN should equal asserted callsign for self-authored events
    if E.callsign and sess.cert_cn and E.callsign != sess.cert_cn \
       and E.callsign not in sess.delegated_callsigns:
        raise alert("callsign-cn-divergence", uid=E.uid, callsign=E.callsign)

    # GeoChat authorship: sender must match the publishing cert
    if E.chat and E.chat.senderCallsign not in (sess.cert_cn, *sess.delegated_callsigns):
        raise alert("chat-sender-impersonation", sender=E.chat.senderCallsign)

    # T1b two live sessions / two certs claiming one uid right now
    if distinct_certs_asserting(E.uid, window=30s) >= 2:
        raise alert("uid-concurrent-assertion", uid=E.uid)

    # takv device-fingerprint churn for a stable uid
    fp = fingerprint_history.get(E.uid)
    if fp and E.takv and (E.takv.device, E.takv.platform) not in fp:
        flag("takv-fingerprint-churn", uid=E.uid, device=E.takv.device)

    # T5 group/role escalation on a stable identity
    if owner and E.group_role and E.group_role not in owner.known_roles:
        flag("group-role-escalation", uid=E.uid, role=E.group_role)

    update_identity_history(E)
```

**Confounders / false positives:** legitimate device re-enrollment or re-provisioning
gives an EUD a **new cert with the same `uid`/callsign** (serial changes without an
attack) — re-key the binding on an authenticated enrollment / cert-signing (`8446`)
event, don't alarm. Some workflows legitimately let one cert speak for several
identities — a gateway, a sensor bridge (adsbcot/aiscot), or a server-side plugin
re-emitting tracks — which need an explicit `delegated_uids`/`delegated_callsigns`
allow-list. A user genuinely swapping devices produces real `takv` churn; a real
role promotion produces a legitimate `__group/@role` change. Require corroboration
(e.g. cert mismatch *and* concurrent assertion, or mismatch *and* fingerprint churn)
before high-severity paging, and treat lone fingerprint/role flags as advisory.

## Mitigations / hardening
- **Bind identity to the cert at the server (highest-value control).** Enforce
  (or, where the product lacks it, add via plugin/proxy) that a connection may only
  publish events whose `uid`/`callsign`/`__group` fall within the set enrolled for
  that cert CN. This turns the flagship detection into prevention and closes the
  root weakness behind the entire DEC/IMP family.
- **CN==callsign provisioning.** Issue one cert per device with `uid`/callsign baked
  into the CN, scope group membership tightly, and validate `__chat/@senderCallsign`
  and `__group` against the cert at ingest.
- **Per-`uid` ownership / first-writer pinning.** Reject or quarantine events
  asserting a `uid` already owned by a different active cert session rather than
  blindly applying last-write-wins.
- **Cert hygiene.** Revoke promptly on device loss/compromise so a stolen
  enrollment package cannot publish into the victim's channel.
- **Ship telemetry to a SIEM.** `takserver-messaging.log` + SSL-listener cert logs +
  persisted CoT, joined on session, so the cert<->persona mismatch is queryable;
  watch for silent disabling of `marti_data_access_audit_log` (anti-forensics).
- **Operator UX:** surface an "identity conflict" / "disputed sender" indicator when
  the server sees competing writers for one `uid`/callsign, so operators don't trust
  a silently impersonated icon or chat line.

## Notes & open questions
- This is the **root identity primitive** of the catalog. The same unbound-persona
  mechanism is specialized into position overwrite
  ([TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/README.md)), ghost-unit
  injection ([TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/README.md)),
  affiliation flip ([TAK-IMP-003](../TAK-IMP-003-affiliation-flip/README.md)),
  forced marker removal ([TAK-IMP-005](../TAK-IMP-005-forced-marker-removal/README.md)),
  and forged emergency beacons
  ([TAK-IMP-006](../TAK-IMP-006-forged-emergency-beacon/README.md)). It consumes
  discovery output from
  [TAK-DIS-001](../TAK-DIS-001-unauth-marti-enumeration/README.md) and the passive
  read of [TAK-COL-001](../TAK-COL-001-passive-cop-subscription/README.md).
- **Open question — binding bootstrap.** The cert<->persona binding must be learned
  or provisioned. Can it be derived safely at enrollment (cert-signing `8446` events)
  without a manual roster, and how should it survive legitimate re-key without
  opening a window for impersonation? Relates to the federation-provenance theme when
  the victim identity originates from a remote federate (P4).
- **Open question — delegation modeling.** Sensor bridges and plugins legitimately
  speak for many identities; a principled allow-list / delegation schema (rather than
  ad-hoc exceptions) is unsolved and is the main source of false positives for the
  flagship control.
