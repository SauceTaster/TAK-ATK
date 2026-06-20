---
id: TAK-EVA-001
title: Rogue Client Fingerprint
tactic: Defense Evasion
status: theoretical
coverage: both
position: P1
components: [tak-server, atak-civ, wintak-civ, itak, opentakserver, pytak, takproto]
civ_tooling: true
tooling: [pytak, takproto, goatak, custom-mtls-client, openssl]
detectability: medium
references:
  - "[pytak configuration](https://pytak.readthedocs.io/en/stable/configuration/)"
  - "[takproto protocol description](https://takproto.readthedocs.io/en/latest/tak_protocols/)"
  - "[De-mystifying the TAK protocol (Ballantyne)](https://www.ballantyne.online/de-mystifying-the-tak-protocol/)"
  - "[OpenTAKServer security docs](https://docs.opentakserver.io/security.html)"
  - "[TAK Server (TAK-Product-Center)](https://github.com/TAK-Product-Center/Server)"
  - "[Security of ADS-B (Strohmeier et al.)](https://arxiv.org/abs/1307.3664)"
---
# TAK-EVA-001 — Rogue Client Fingerprint

## Summary
An adversary who already holds a valid enrolled client certificate connects to the TAK Server CoT stream (TCP/TLS 8089) using non-ATAK tooling — `pytak`, `takproto`, `goatak`, or a hand-rolled mTLS client — rather than a genuine ATAK-CIV / WinTAK-CIV / iTAK application. To the COP this looks identical to a normal participant: tracks, chat, and alerts appear under a legitimate cert. The evasion goal is to make automated and human-driven content (spoofed PLI, mass injects, scripted deletes) indistinguishable from a real operator's app, defeating any defense that implicitly trusts "if it speaks CoT over mTLS, it must be ATAK." A variant connects with a certificate signed by an issuer outside the local enrolling CA, exploiting servers that validate the chain loosely or trust a federated/extra CA.

## Preconditions / Required access
- **P1 (default):** A valid enrolled client certificate accepted by the server's truststore, plus the messaging port reachable (8089). No special role, mission ownership, or admin rights are needed — any authenticated client may stream CoT.
- **Issuer-mismatch variant:** A certificate from any CA the server's truststore will chain to. This is **P1** if the extra CA was legitimately added (e.g. a federation truststore entry), or edges toward **P3/P4** if the adversary added the CA themselves (see [TAK-PRV-003](../TAK-PRV-003-rogue-server-truststore-mitm/) truststore manipulation and [TAK-CMD-002](../TAK-CMD-002-rogue-federation-peer/) federation peer).
- No interactive ATAK install is required; the tooling runs headless on a laptop, VM, or container.

## Attack
The trust assumption abused is the conflation of **transport authentication** with **client identity and behavior**. The X.509 client cert authenticates only the *connection*; nothing in the TAK protocol binds the connection to a particular *application*. ATAK, WinTAK, and iTAK are simply CoT producers — their packets carry no signed "I am genuine ATAK" attestation. Any TLS stack presenting an accepted cert can open an 8089 session and emit byte-identical TAK Protocol v1 (`0xbf <varint len>` framed `TakMessage` protobuf) or legacy CoT XML.

Because `pytak`/`takproto`/`goatak` use general-purpose TLS libraries (OpenSSL, Go `crypto/tls`, Python `ssl`), their ClientHello — cipher suites, extensions, supported groups, ALPN — differs from the Android/Java (ATAK), .NET (WinTAK), or iOS (iTAK) stacks. That difference is *observable* but is **not** something the server enforces; it will happily accept the session. The adversary thereby gains the full CoT write surface (PLI spoofing, hostile atoms, `b-a-*` alerts, `t-x-d-d` deletes) while wearing a legitimate cert, and can drive it at machine cadence far exceeding a human tapping a tablet.

The issuer-mismatch variant abuses **loose chain validation**: some deployments trust a broad truststore (multiple CAs, a federation CA, or a misconfigured `CoreConfig.xml`), so a cert whose issuer DN is *not* the local signing CA still authenticates. The asserted `uid`/`callsign`/`__group` remain sender-controlled and unbound to the cert (cross-cutting T1).

### Illustrative artifact (lab-only, fabricated)
A headless client presenting an enrolled cert and emitting a PLI under a fabricated identity (no runnable client config shown — only the resulting wire artifact):
```xml
<event version="2.0" uid="GHOST-1138" type="a-f-G-U-C"
       time="2026-06-20T14:00:00Z" start="2026-06-20T14:00:00Z"
       stale="2026-06-20T14:05:00Z" how="m-g">
  <point lat="12.3456" lon="-98.7654" hae="40.0" ce="9.0" le="9.0"/>
  <detail>
    <contact callsign="LAB-ALPHA" endpoint="*:-1:stcp"/>
    <__group name="Cyan" role="Team Member"/>
    <takv device="x86_64" platform="pytak" version="0.0-lab" os="linux"/>
    <track course="0.0" speed="0.0"/>
  </detail>
</event>
```
Tells: `takv/@platform="pytak"` (genuine apps report `ATAK-CIV` / `WinTAK` / `iTAK`), grid-clean `ce/le`, and zero `track` jitter. A sophisticated adversary forges `takv` to mimic ATAK — so `takv` is a weak signal, while the **TLS fingerprint** and **message cadence** are harder to fake.

## Observable artifacts
**On the wire (8089):**
- TLS ClientHello fingerprint (JA3 / JA3 hash) that does **not** match the baselined set of genuine ATAK/WinTAK/iTAK stacks; correspondingly an unusual JA3S pairing if the server negotiates differently. Library defaults (Go, Python `ssl`, OpenSSL CLI) cluster tightly and differ from mobile/.NET stacks.
- ALPN, cipher-suite ordering, and TLS extension set inconsistent with the app the cert is "supposed" to be.
- Optional plaintext `0xbf` framing or mesh traffic to `239.2.3.1:6969` if the rogue tool is misconfigured to mesh.

**Server telemetry:**
- `takserver-messaging.log`: session open for a cert CN, followed by event/PLI write rates that exceed plausible human cadence (e.g. PLI faster than the ~1–2/s a genuine app emits, or burst injects).
- API/auth logs and the connection record showing the **client-cert issuer DN** — flag any issuer outside the local enrolling CA.
- `takv/@platform` values in stored CoT (`takserver-messaging.log`, OpenTAKServer `euds`/`cot` tables) that are absent from, or inconsistent with, the known-good app set — and, more tellingly, `takv` that *disagrees* with the TLS fingerprint observed for the same session.
- Read/write asymmetry: a genuine operator's app subscribes and renders (reads heavily); a pure injector may write without the corresponding subscription/keep-alive pattern.

**Cross-source:**
- Same cert CN observed simultaneously from a genuine app fingerprint and a rogue fingerprint (cert sharing / cloned cert on a second host).
- `__group`/`callsign` asserted by the session falling outside the historical set for that CN.

## Detection (conceptual)
Primary logic combines **network/transport fingerprinting** (T9), **cert↔identity binding** (T1), and **rate/volume anomalies** (T4). Baseline the JA3 hashes produced by genuine ATAK-CIV / WinTAK-CIV / iTAK across versions and platforms (collect at a TLS-terminating proxy or passive tap on 8089). Treat the baseline as an allowlist: any session that speaks CoT but presents an unrecognized JA3 is suspect. Independently, parse the negotiated client-cert issuer DN and alert when it is not the local signing CA. Finally, derive per-CN event and PLI rates from `takserver-messaging.log` and flag sustained cadence above a human ceiling.

```text
genuine_ja3 = baseline_set(ATAK_CIV, WinTAK_CIV, iTAK)   # multi-version
LOCAL_CA    = config.enrolling_ca_dn

on tls_session(s):
    if s.client_cert.issuer_dn != LOCAL_CA:
        alert("cert issuer outside local CA", s.cn, s.issuer_dn)   # T1
    if s.ja3 not in genuine_ja3 and session_speaks_cot(s):
        alert("unrecognized JA3 speaking CoT", s.cn, s.ja3)        # T9

on cot_event(e):                                  # join event -> session s
    bump_rate(s.cn)
    if rate_1s(s.cn) > HUMAN_PLI_CEILING:                          # T4
        alert("super-human CoT cadence", s.cn, rate_1s(s.cn))
    if e.detail.takv.platform not in known_apps \
       or platform_disagrees_with_ja3(e.detail.takv.platform, s.ja3):
        alert("takv/JA3 mismatch", s.cn, e.detail.takv.platform, s.ja3)
```
Defense in depth matters because each signal alone is evadable: `takv` is forgeable, JA3 can be mimicked with effort, and rate can be throttled. The strength is the **conjunction** — forging a genuine JA3, a matching `takv`, *and* keeping human cadence while still achieving the attack's goal is substantially harder than any one.

**Confounders / false positives:** Legitimate automation is common in TAK ecosystems — server-side bots, sensor feeders, `pytak`-based bridges/gateways, ADS-B/AIS injectors, and data-broker integrations all use non-ATAK stacks over enrolled certs and may legitimately exceed human cadence. Maintain an allowlist of sanctioned automation CNs/JA3s. ATAK plugins, app/OS updates, and new TLS library versions shift JA3 and will trip a stale baseline (version drift). Federated/partner certs legitimately carry non-local issuer DNs (handle via T6, not as rogue clients). Treat alerts as *triage signals*, not verdicts.

## Mitigations / hardening
- **Per-client-cert scoping:** issue narrowly (one cert per device/user), discourage cert sharing, and enable revocation (CRL/OCSP) so a leaked cert can be cut off.
- **Strict chain validation:** ensure the messaging truststore chains *only* to the intended enrolling CA; audit `CoreConfig.xml` and the truststore for stray/extra CAs (FIM, T7). Keep federation truststores separate and provenance-tagged.
- **JA3/JA3S baselining at the edge:** deploy a passive TLS fingerprint sensor or fingerprint-aware proxy on 8089 and feed the allowlist/anomaly stream to the SIEM.
- **Behavioral baselining per CN:** alert on cadence, read/write asymmetry, and `__group`/`callsign` drift outside historical norms.
- **Sanctioned-automation registry:** explicitly enroll known bots/feeders with documented certs and JA3s so they don't generate noise and so *unregistered* automation stands out.
- **Keep the messaging port off the public internet** where feasible; restrict 8089 to expected client networks.

## Notes & open questions
- JA3 mimicry is an arms race: a determined adversary can clone a genuine ClientHello (e.g. via uTLS-style libraries), collapsing T9 signal — the durable detector is the *conjunction* with behavioral and binding signals. JA3 stability across ATAK-CIV versions/devices is itself an open empirical question for this repo.
- The injection-cleanliness angle (GNSS jitter / too-clean PLI, T3 [OPEN]) is complementary here but unstudied for CoT — see related work.
- Relates to [TAK-IMP-001](../TAK-IMP-001-uid-hijack-position-overwrite/) (UID hijack / position overwrite under a valid cert), [TAK-IMP-003](../TAK-IMP-003-affiliation-flip/) (affiliation flip), [TAK-IMP-005](../TAK-IMP-005-forced-marker-removal/) (forced marker removal via `t-x-d-d` deletes), and federation-provenance techniques (T6) for the issuer-mismatch variant. Cert↔callsign binding (T1) is the shared flagship control.
- The ADS-B literature ([Strohmeier et al.](https://arxiv.org/abs/1307.3664)) is the closest analog: an authenticated/unauthenticated transport carrying sender-asserted position, where physics- and provenance-based detection backstop the lack of source binding.
