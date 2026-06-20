---
id: TAK-IMP-003
title: Affiliation Flip
tactic: Deception / Impact
status: poc
coverage: both
position: P1
components: [ATAK-CIV, iTAK, WinTAK-CIV, TAK Server, OpenTAKServer, FreeTAKServer, taky, pytak, takproto, node-CoT]
civ_tooling: true
tooling: [pytak, takproto, node-CoT, cotlib]
detectability: medium
references:
  - "[CoT Base-Event Schema XSD](https://github.com/deptofdefense/AndroidTacticalAssaultKit-CIV/blob/main/takcot/mitre/CoT%20Base-Event%20Schema%20%20(PUBLIC%20RELEASE).xsd)"
  - "[MITRE CoT Message Router User's Guide](https://www.mitre.org/sites/default/files/pdf/09_4937.pdf)"
  - "[node-CoT type catalog](https://github.com/dfpc-coe/node-CoT)"
  - "[cotlib (Go, validation)](https://github.com/NERVsystems/cotlib)"
  - "[OpenTAKServer security/Marti/Mission docs](https://docs.opentakserver.io/security.html)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
---

# TAK-IMP-003 — Affiliation Flip

## Summary
An operator watching the Common Operating Picture sees a tracked entity silently change
sides: a known friendly unit re-colours to hostile red, or — more dangerously — a real
threat already marked `a-h-*` is downgraded to friendly/neutral/unknown and stops drawing
attention. The attacker never moves the icon or changes its `uid`; they re-emit the same
CoT event with one character of the `type` affiliation field flipped (`a-f-*` ↔ `a-h-*`,
or down to `u`/`n`). Because of last-write-wins on `uid`, the freshest event repaints the
existing entity in place, so operators may engage a fabricated "hostile" that is really a
friendly, or wave past a hostile that has been laundered into a neutral blip.

## Preconditions / Required access
- Valid enrolled client cert (P1); no special role, mission ownership, or admin rights.
  The cert authenticates the TLS 8089 *connection* only.
- Knowledge of (or the ability to observe) a target `uid` already present on the COP — the
  attacker is subscribed to the same channel/group and simply reads the `uid` off the
  stream (see [TAK-COL-001](../TAK-COL-001-passive-cop-subscription/)). No discovery beyond
  passive subscription is needed.
- The `type` field (and therefore the affiliation character) is **sender-asserted** and is
  not bound to the cert, the originating EUD, or the prior history of that `uid`.
- Mesh variant: the same flip can be injected unauthenticated on UDP multicast
  239.2.3.1:6969, which is an on-path/RF scenario (P0); this page treats the authenticated
  stream as default.

## Attack
The technique abuses the trust assumption that **the affiliation of an entity is owned by
whoever originally created it and only changes through legitimate operator action**. In CoT
there is no such ownership: the `type` string is fully attacker-controlled, and the
last-write-wins merge keyed on `uid` means any session that re-emits an event for an
existing `uid` redefines that entity — including its affiliation.

The affiliation character sits in the second field of an atom `type`
(`a-<affiliation>-<dimension>-...`): `f`=friend, `h`=hostile, `n`=neutral, `u`=unknown,
`p`=pending, `s`=suspect. The attacker:

1. Observes a live entity, e.g. `uid="ANDROID-deadbeef"`, `type="a-f-G"` (friendly ground).
2. Crafts a new event with the **same `uid`**, a `time`/`start` newer than the genuine
   event, a `stale` far enough out to win, and the affiliation char swapped — `a-h-G`
   (provoke engagement of a friendly) or, in the more insidious direction, takes a real
   `a-h-G` hostile and re-emits it as `a-n-G`/`a-u-G` so it loses its threat colour and
   alerting.
3. Re-sends on the same cadence as genuine PLI so the flip "sticks" against the real
   sender's refreshes — a low-rate overwrite duel (relates to
   [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/)), not a flood.

The deception is potent precisely because every other attribute (position, callsign,
`__group`, track) can be copied verbatim from the genuine event, so the entity looks
continuous and trustworthy — only its side changes. A single-character edit in one field
inverts the engage/avoid decision the operator makes from the map.

### Illustrative artifact (lab-only, fabricated)
```xml
<!-- Genuine event already on the COP (friendly ground unit):
     uid=ANDROID-deadbeef type=a-f-G ... -->

<!-- Attacker re-emits SAME uid with affiliation flipped f -> h, newer time,
     position/callsign copied verbatim so it repaints in place. Sent on TLS 8089
     by cert CN=LAB-ALPHA, which does NOT own this uid. -->
<event version="2.0" uid="ANDROID-deadbeef" type="a-h-G"
       time="2026-06-20T12:00:05Z" start="2026-06-20T12:00:05Z"
       stale="2026-06-20T12:05:05Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="42.0" ce="9.0" le="9.0"/>
  <detail>
    <contact callsign="LAB-BRAVO"/>
    <__group name="Blue" role="Team Member"/>
    <track course="270.0" speed="1.2"/>
  </detail>
</event>
<!-- Inverse, higher-impact variant: take a real a-h-G hostile and re-emit as
     a-n-G / a-u-G so it drops its red colour and any hostile-based alerting. -->
```

## Observable artifacts
- **Affiliation transition on a stable `uid`:** the same `uid` carries `type="a-f-G"` then
  `type="a-h-G"` (or down to `n`/`u`) across consecutive events. The dimension and remaining
  type subtree are unchanged; only the affiliation char moves. This is the core single-source
  tell and is directly visible in `takserver-messaging.log` and the CoT store (`cot`/`points`
  tables) by grouping events per `uid` over time.
- **Transport-identity mismatch:** the flipping event arrives on a *different* TLS session /
  cert CN than the one that previously refreshed that `uid`. Joining each CoT event to its
  cert session shows two distinct CNs writing one `uid`, the newcomer asserting an affiliation
  the original never used (flagship cert↔UID binding theme).
- **Hostile atom from an internal cert:** an `a-h-*` (or `a-s-*` suspect) event sourced from
  an enrolled, internal EUD cert that historically only emitted friendly atoms.
- **Overwrite duel / flapping:** if the genuine sender keeps refreshing, the affiliation
  oscillates `f→h→f→h` as the two writers fight over last-write-wins — a rapid, repeated
  affiliation toggle on one `uid` that no real entity produces.
- **Provenance smell:** copied events may retain `how="m-g"` while position is grid-snapped or
  byte-identical to the prior event (no GNSS jitter between refreshes), and `takv` may differ
  from the genuine sender's platform string.

## Detection (conceptual)
Primary signal is **per-`uid` affiliation stability** (theme: *Type/affiliation/emergency
anomalies*) cross-checked against **transport identity** (flagship: *Cert↔callsign/UID/group
binding*). Maintain, per `uid`, the affiliation char history and the set of cert CNs that have
written it. Alert when an established `uid`'s affiliation char changes — and escalate hard when
the change coincides with a *new* cert CN writing that `uid`, when a hostile atom appears from
an internal cert, or when the affiliation flaps. The friendly→hostile direction risks fratricide
of the COP picture; the hostile→neutral/unknown direction is stealthier (it *removes* a signal)
and deserves equal weight in the rule.

```text
# Conceptual, not a shippable rule.
state[uid] = { aff_hist: [], owner_cns: set(), last_seen: t }
INTERNAL_CERTS  = set(enrolled human/EUD cert CNs)
ALLOW_AFF_CHANGE = set(certs/roles permitted to re-classify, e.g. analyst/fusion)

def affiliation(type_str):           # 'a-<aff>-<dim>-...'
    return type_str.split('-')[1] if type_str.startswith('a-') else None

on each cot_event e on session s (cert_cn = s.cert_cn):
    a = affiliation(e.type)
    st = state[e.uid]
    prev = st.aff_hist[-1] if st.aff_hist else None

    score = 0
    if prev and a != prev:                                    score += 2  # affiliation flip
    if a in {'h','s'} and prev in {'f','n','u'}:              score += 1  # benign -> threat
    if prev in {'h','s'} and a in {'f','n','u'}:              score += 2  # threat -> laundered (stealth)
    if cert_cn not in st.owner_cns and st.owner_cns:          score += 2  # new writer for this uid
    if a in {'h','s'} and cert_cn in INTERNAL_CERTS:          score += 1  # hostile from inside
    if flapping(st.aff_hist):                                 score += 1  # f<->h oscillation
    if cert_cn in ALLOW_AFF_CHANGE:                           score  = 0  # sanctioned reclassifier

    st.aff_hist.append(a); st.owner_cns.add(cert_cn); st.last_seen = now
    if score >= 3: raise alert("affiliation flip", e.uid, prev, a, cert_cn)
```

**Confounders / false positives:** legitimate re-classification is real — an operator or an
intel/fusion workflow may correctly upgrade an `unknown`/`pending` to `hostile` or resolve a
contact to `friend`; analyst tools and some sensor bridges revise affiliation as confidence
grows. `u`/`p`→anything is normal early-track behaviour and should be weighted low. Mission
sync and federation can replay an entity under a different channel, looking like a new writer.
Allowlist sanctioned reclassifier certs/roles, treat `unknown`/`pending` origins leniently, and
reserve high scores for flips on a *stable, previously-classified* `uid` written by a new or
internal cert.

## Mitigations / hardening
- **Server-side affiliation-change policy:** treat the affiliation char as semi-immutable per
  `uid`; require an explicit, role-gated reclassification path, and reject or quarantine
  affiliation changes from a cert that does not own the `uid`.
- **Bind cert to identity:** enforce (or alert on) CN==callsign and that a session may only
  re-emit `uid`s it originated; an event whose `uid` was last owned by another CN is suspect.
- **Reject hostile atoms from internal certs** unless explicitly authorized for threat tasking.
- **Group/channel scoping:** confine each cert to its assigned `__group`(s) so an attacker
  cannot overwrite entities on channels they should not influence.
- **Operator UX:** surface affiliation-change provenance — show *which cert* last set an
  entity's side and flag side-changes that came from a different source than prior updates;
  optionally require operator acknowledgement before a tracked entity re-colours.
- **Schema/validity at the edge** (cotlib / node-CoT type validation) to reject malformed types,
  though note a *valid* affiliation flip passes schema checks — this is a semantic, not syntactic,
  defence.

## Notes & open questions
- Relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID hijack /
  position overwrite) — same last-write-wins overwrite primitive and overwrite-duel dynamics,
  applied to the `type` field instead of `point`.
- Relates to [TAK-IMP-002](../TAK-IMP-002-ghost-unit-injection/) (ghost-unit / phantom-track
  injection) — affiliation control also lets a flood paint fabricated hostiles; the flip
  variant instead subverts *existing* trusted entities.
- Relates to [TAK-IMP-005](../TAK-IMP-005-forced-marker-removal/) (forced marker removal) and
  to `t-x-d-d` delete techniques — laundering a hostile to neutral is a "soft delete" of threat
  signal without removing the icon.
- The hostile→neutral/unknown direction is the higher-impact, lower-detectability case: it
  *removes* an alerting signal rather than adding a noticeable one, so absence-of-threat is
  harder to notice than presence-of-fake-threat. Detection should weight it at least as heavily.
- Open question: can per-`uid` affiliation baselining cleanly separate malicious flips from
  legitimate analyst re-classification without a maintained allowlist of reclassifier roles?
  Likely not without explicit provenance metadata on who is authorized to re-classify.
