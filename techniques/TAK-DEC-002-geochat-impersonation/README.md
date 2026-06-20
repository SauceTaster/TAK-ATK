---
id: TAK-DEC-002
title: GeoChat Impersonation
tactic: Deception / Collection
status: poc
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky, pytak]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, ATAK-CIV]
detectability: medium
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
---
# TAK-DEC-002 — GeoChat Impersonation

## Summary
A holder of any enrolled client cert can post a GeoChat message (`b-t-f`) that appears, in every recipient's chat window, to come from someone else — a trusted callsign, a team lead, or a dispatcher — by setting the `<__chat senderCallsign>`, the embedded `senderUid`, the `<chatgrp>` membership, and the `<link uid>` to a victim identity it does not own. The operator reads a false order ("fall back to the river," "weapons free"), a coordination message, or a malicious URL/file link as if it were authentic, because the chat UI trusts the asserted sender. With a crafted `<marti><dest callsign>` (or `<dest mission>`) the attacker can target one specific operator privately or, by omitting `dest`, broadcast to everyone on the net. Net effect: the chat channel — the human coordination layer that sits *above* the map — is turned into a forged-orders and phishing vector.

## Preconditions / Required access
- Valid enrolled client cert and an open mutual-TLS stream to TAK Server CoT on 8089 (**P1**); no special role, mission ownership, or admin rights required.
- Alternatively, on a meshed deployment, the ability to put frames onto UDP multicast `239.2.3.1:6969` (**P0**, no auth at all) delivers forged chat directly to mesh peers.
- The attacker only needs to *assert* the chat-identity fields (`senderCallsign`, `senderUid`, `chatgrp`, `link uid`) and the routing fields (`marti/dest`) in a `b-t-f` event. None of those is bound to the client cert; the cert authenticates the *connection*, not the chat sender (the core trust assumption abused here, shared with TAK-DEC-001/TAK-IMP-001).

## Attack
GeoChat is carried as an ordinary CoT event of type `b-t-f`. The human-readable text and all sender identity live entirely in `<detail>`: a `<__chat>` element carries `senderCallsign`, an `id`, and a nested `<chatgrp>` describing the conversation members (`uid0`, `uid1`, …); a `<remarks>` element carries the message body (with its own `source`/`sourceUid` attributes); a `<link>` binds the message to a sender UID; and an optional `<marti>` with one or more `<dest callsign="…">` (or `<dest mission="…">`) tells the server where to route it. The displaying client renders `senderCallsign` as the author and groups the message into the conversation named by `<chatgrp>`.

The abuse is that every one of those fields is sender-asserted and unverified:

1. **Sender forgery.** Set `<__chat senderCallsign>`, the `<remarks source>/sourceUid`, and `<link uid>` to a *trusted* operator's callsign/UID. The message lands in the victim's chat thread attributed to that operator. Recipients have no in-band way to tell it apart from a genuine post — there is no signature over the chat body, only the cert on the transport, and the server does not cross-check the asserted sender against that cert CN.
2. **Conversation hijack / context theft.** Populate `<chatgrp>` with the UIDs of a real team's members (or a real mission/room id) so the forged message threads *into* an existing trusted conversation rather than appearing as a stray DM. This both increases believability and can leak the attacker into a group it was never added to.
3. **Targeted vs. broadcast delivery.** Add `<marti><dest callsign="VICTIM"/>` to deliver privately to one operator (so witnesses never see the forgery), or omit `dest` entirely to fan the message out to the whole net (mass false-order / mass-phish). A `<dest mission>` routes into a mission's chat room.
4. **Malicious payloads.** The `<remarks>` body can carry a URL or a data-package/file link; an operator who taps it may fetch attacker-controlled content, a hostile data package (relates to data-package import abuse), or a credential-phish page — chat becomes a delivery channel, not just a deception one.

### Illustrative artifact (lab-only, fabricated)
Forged direct GeoChat impersonating a trusted callsign, privately targeted at one victim (fabricated values):
```xml
<event version="2.0" uid="GeoChat.LAB-ALPHA.LAB-BRAVO.0123456789" type="b-t-f"
       how="h-g" time="2026-06-20T12:00:00Z"
       start="2026-06-20T12:00:00Z" stale="2026-06-20T12:10:00Z">
  <point lat="12.3456" lon="-98.7654" hae="0.0" ce="9999999.0" le="9999999.0"/>
  <detail>
    <__chat parent="RootContactGroup" groupOwner="false"
            chatroom="LAB-BRAVO" id="ANDROID-deadbeef" senderCallsign="LAB-ALPHA">
      <chatgrp uid0="ANDROID-deadbeef" uid1="ANDROID-cafef00d" id="ANDROID-cafef00d"/>
    </__chat>
    <link uid="ANDROID-deadbeef" type="a-f-G-U-C" relation="p-p"/>
    <__group name="Cyan" role="Team Member"/>
    <marti>
      <dest callsign="LAB-BRAVO"/>
    </marti>
    <remarks source="BAO.F.ATAK.ANDROID-deadbeef" sourceUid="ANDROID-deadbeef"
             to="ANDROID-cafef00d" time="2026-06-20T12:00:00Z">fall back to grid 12.34/-98.76 now — fabricated lab order, not real</remarks>
  </detail>
</event>
```
Note the impersonation: the sending cert does **not** own `ANDROID-deadbeef` / `LAB-ALPHA`, yet `senderCallsign`, `link uid`, `chatgrp uid0`, and `remarks sourceUid` all assert that identity. Omitting the `<marti>` block instead broadcasts the same forged order to the entire net. (No runnable injector is shown here; lab PoCs live elsewhere in the repo.)

## Observable artifacts
- **On the wire / mesh:** `b-t-f` events on the 8089 stream or as `0xbf`-framed protobuf on `239.2.3.1:6969`. The discriminating signal is internal inconsistency: `senderCallsign`, `link uid`, `chatgrp uid0`, and `remarks sourceUid` should all describe the *same* identity, and that identity should match the cert CN of the session that sent the frame.
- **Server telemetry:** `takserver-messaging.log` records the inbound chat CoT and its originating connection; correlating the asserted `senderCallsign`/`senderUid` against the TLS cert CN of that session exposes the binding violation. OpenTAKServer's relational CoT store (`cot`/`euds` tables) lets you reconstruct who actually sent each chat row vs. who it claims to be from, and whether the `chatgrp` membership matches the real group roster.
- **Cross-source:** a chat whose `senderUid` is a UID whose *PLI* stream is published by a different cert (or no session at all) is anomalous — a sender cannot legitimately chat from a UID it never owns on the position channel. A `dest mission`/`chatgrp` referencing a room the originating cert was never a member of indicates conversation hijack.
- **Content tells:** `<remarks>` containing URLs, `file://`/data-package links, or scheme-bearing tokens; order-like imperative language ("fall back," "weapons free," "RV at"); a single sender suddenly addressing many `dest` callsigns; or a burst of no-`dest` broadcasts above the chat baseline.
- **Field tells:** `how="m-g"` (machine) on a chat a human supposedly typed, grid-snapped/zero `point`, `ce/le` sentinel values, or a `senderCallsign` whose CN-convention mapping does not exist among enrolled certs.

## Detection (conceptual)
Treat GeoChat sender identity as **unauthenticated until proven**, exactly like map identity. The flagship signal is **cert ↔ callsign/UID/group binding** (T1): for every `b-t-f`, resolve the TLS cert CN of the originating session and verify that every asserted identity field — `__chat senderCallsign`, the embedded `senderUid`/`link uid`, `remarks sourceUid`, and the first `chatgrp` member — falls inside the set historically owned by that CN (by convention CN == callsign). Any cross-field disagreement *or* any field outside the cert's owned set is a forged-sender alert. Layer **type/affiliation/emergency anomalies** (T5) — chats whose `chatgrp`/`dest` reference a room or roster the sender never belonged to (conversation hijack) — and **rate/volume anomalies** (T4) for an unusual no-`dest` broadcast count or a single cert addressing an abnormal fan-out of `dest` callsigns. Independently, content-scan `<remarks>` for URL/file links and flag them for review.

```text
on cot_event e with tls_session s:
    if e.type == "b-t-f":
        owner   = cert_identity(s)                    # CN of the client cert
        owned   = historical_identities[owner]        # uids/callsigns this CN has owned
        claimed = {
            "callsign":  e.chat.senderCallsign,
            "senderUid": e.chat.id_or_link_uid,        # __chat id / link uid
            "remarkUid": e.remarks.sourceUid,
            "grpUid0":   e.chat.chatgrp.uid0,
        }

        # (1) cross-field consistency: all asserted ids must agree
        if not all_same_identity(claimed):
            alert("geochat sender fields disagree", e, s, claimed)

        # (1) binding: asserted sender outside this cert's owned set
        if claimed.callsign not in owned.callsigns or claimed.senderUid not in owned.uids:
            alert("geochat impersonation: sender outside cert ownership", e, s)

        # (5) conversation hijack: chatting into a room/group never joined
        room = e.chat.chatroom or e.marti.dest_mission
        if room and owner not in members_of(room):
            alert("geochat into group not joined by sender", e, s, room)

        # content: malicious/phishing payload
        if contains_url_or_filelink(e.remarks.text):
            review("geochat carries link payload", e, s)

        # (4) volume: broadcast / fan-out anomalies
        if e.marti is None or e.marti.dest_count == 0:
            broadcast_rate.incr(owner)
        if broadcast_rate(owner, window="1h") > baseline(owner) * K \
           or e.marti and e.marti.dest_count > fanout_norm:
            alert("anomalous geochat broadcast/fan-out", owner)
```

**Confounders / false positives:** legitimate chat is high-volume and conversational, so binding rules must tolerate normal churn — an operator on a freshly issued cert has no history (false impersonation alert), and shared-device or role-handoff workflows legitimately surface one callsign across several certs. Many genuine chats carry URLs (links to imagery, missions, situation reports), so the link-payload signal is a *review* trigger, not an auto-block. Broadcast/all-call messages are a normal SOP for dispatchers and team leads, so the no-`dest` volume rule needs role allow-listing and per-deployment baselining. Bridges, bots, and federation relays legitimately emit chat on behalf of other identities and will trip naive binding unless tagged as relays (see federation provenance, T6).

## Mitigations / hardening
- **Bind chat identity to cert at the server.** Enforce (or at minimum alert on) consistency of `senderCallsign`/`senderUid`/`chatgrp`/`link uid` with the authenticated cert CN; quarantine chats whose asserted sender is outside the cert's owned set. The stock pipeline does not enforce this.
- **Govern group/room membership.** Reject or flag chats whose `chatgrp`/`dest mission` references a room the sender is not a member of, to defeat conversation hijack and unauthorized group leakage.
- **Treat chat links as untrusted.** Render URLs/file links with explicit provenance, warn before fetch, and disallow auto-import of data packages referenced from chat (relates to package-import abuse); operators should treat tapped links from chat as suspicious by default.
- **Keep the audit trail honest.** Ensure `marti_data_access_audit_log` is enabled (its silent disabling is itself an anti-forensics signal) and retain `takserver-messaging.log` long enough to reconstruct who actually sent each forged message.
- **Operator discipline.** Train operators that a chat sender can be forged; require voice/secondary-channel confirmation before acting on consequential orders ("fall back," "weapons free," movement changes) received over GeoChat, regardless of the displayed callsign.

## Notes & open questions
- Closely related to **[TAK-DEC-001](../TAK-DEC-001-callsign-uid-impersonation/)** (callsign/UID impersonation on the map): this is the same cert-vs-asserted-identity trust gap applied to the *chat* layer rather than the *position* layer, and the two combine — a forged PLI plus a forged chat from the same fake callsign is far more convincing than either alone.
- Shares the unbound-identity root cause with **[TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/)** (UID hijack / position overwrite) and the all-broadcast routing surface with **[TAK-IMP-006](../TAK-IMP-006-forged-emergency-beacon/)** (forged emergency beacon).
- The link-payload path is a pivot into data-package / import abuse; a forged chat that delivers a hostile package or phishing URL is a delivery technique, not just deception.
- **Open problem:** there is no in-band cryptographic binding of a chat body to its sender in civilian TAK — detection is entirely out-of-band (cert correlation at the server). An end-to-end signed-chat extension would close this, but none exists in the civilian stack today; injection-cleanliness signatures (T3 [OPEN]) for *scripted* chat flooding vs. human typing cadence remain unstudied for `b-t-f`.
