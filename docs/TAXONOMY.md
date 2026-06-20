# TAK-ATK Taxonomy — post-compromise TAK misuse matrix

An ATT&CK-style map of what an adversary can do **once they already have access**
to a civilian TAK deployment, organized by tactic. Every technique links to its
page (mechanism + observable artifacts + conceptual detection). Read alongside
the [Threat Model](THREAT-MODEL.md) (positions P0–P4) and
[Detection Themes](DETECTION-THEMES.md) (T1–T9).

**Coverage** legend: `both` = attack + detection · `attack-only` = attack +
observable artifacts, detection left as an explicit exercise · `detection-only` =
design-risk with conceptual attack and detection guidance.
**Position** = minimum vantage point required (P0 on-path/RF · P1 authenticated
client · P2 privileged client · P3 server foothold · P4 rogue federate).

## Matrix at a glance

| Recon / Discovery | Collection / Exfil | Deception / Impact (COP) | Identity & Comms | Defense Evasion | Persistence | Lateral / C2 | PrivEsc / Cred | Replay |
|---|---|---|---|---|---|---|---|---|
| DIS-001 | COL-001 | IMP-001 · IMP-002 · IMP-003 | DEC-001 | EVA-001 | PER-001 · PER-002 | CMD-001 | PRV-001 | RPL-001 |
| DIS-002 | COL-002 | IMP-004 · IMP-005 · IMP-006 | DEC-002 | EVA-002 | PER-003 · PER-004 | CMD-002 | PRV-002 | |
| | COL-003 · COL-004 | IMP-007 · IMP-008 · IMP-009 | | EVA-003 | PER-005 · PER-006 | CMD-003 | PRV-003 | |

---

## Reconnaissance / Discovery (`TAK-DIS`)
Enumerating the deployment, roster, and feeds, largely via unauthenticated or over-trusted TAK Server interfaces.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [DIS-001](../techniques/TAK-DIS-001-unauth-marti-enumeration/) | Unauthenticated Marti API Enumeration | P0 | both | high | Enumerate every EUD/callsign/group/feed via the often-unauthenticated Marti API on 8080. |
| [DIS-002](../techniques/TAK-DIS-002-exposed-server-datapackage-discovery/) | Internet-Exposed Server & Data-Package Discovery | P0 | both | med | Find exposed instances (Shodan) and pull data packages/POIs with no RBAC. |

## Collection / Exfiltration (`TAK-COL`)
Reading the COP, mission data, and feeds with legitimate subscriber or API access.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [COL-001](../techniques/TAK-COL-001-passive-cop-subscription/) | Passive COP Subscription | P1 | attack-only | low | One valid stream connection silently receives all broadcast CoT — no injection. |
| [COL-002](../techniques/TAK-COL-002-mission-bulk-exfiltration/) | Mission / Enterprise-Sync Bulk Exfiltration | P2 | both | med | Bulk-download mission CoT/attachments via Marti mission endpoints. |
| [COL-003](../techniques/TAK-COL-003-cleartext-cot-interception/) | Cleartext CoT Interception | P0 | both | med | Read positions/GeoChat/creds where plaintext CoT (8088) is enabled. |
| [COL-004](../techniques/TAK-COL-004-mesh-multicast-collection/) | Mesh SA Multicast Collection | P0 | both | med | Sniff unauthenticated mesh CoT on `239.2.3.1:6969`. |

## Deception / Impact — COP manipulation (`TAK-IMP`)
Injecting protocol-valid CoT to corrupt the common operating picture — the core capability, since CoT content is client-asserted and never bound to the cert.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [IMP-001](../techniques/TAK-IMP-001-uid-hijack-position-overwrite/) | UID Hijack / Position Overwrite | P1 | both | med | Reuse a victim's `uid`; last-write-wins teleports/freezes their icon for all. |
| [IMP-002](../techniques/TAK-IMP-002-ghost-unit-injection/) | Ghost-Unit / Phantom-Track Injection | P1 | both | med | Flood the COP with fabricated friendly/hostile units. |
| [IMP-003](../techniques/TAK-IMP-003-affiliation-flip/) | Affiliation Flip | P1 | both | med | Flip a unit's affiliation char (`a-f`↔`a-h`) to mislabel friend/foe. |
| [IMP-004](../techniques/TAK-IMP-004-track-teleportation-kinematics/) | Track Teleportation / Implausible Kinematics | P1 | both | high | Successive points imply impossible speed/accel; inflate `ce` to hide it. |
| [IMP-005](../techniques/TAK-IMP-005-forced-marker-removal/) | Forced Marker Removal | P1 | both | high | `t-x-d-d` delete (no ownership check) or force-stale to erase others' markers. |
| [IMP-006](../techniques/TAK-IMP-006-forged-emergency-beacon/) | Forged Emergency Beacon / False Cancel | P1 | both | high | Fake 911/TIC/pan beacon, or silently cancel a real alert (`b-a-o-can`). |
| [IMP-007](../techniques/TAK-IMP-007-geofence-zone-abuse/) | Geofence / Zone Abuse | P1 | both | med | Spurious breach alerts, or delete/resize/move a real geofence or no-go zone. |
| [IMP-008](../techniques/TAK-IMP-008-bus-route-flooding-dos/) | Bus / Route-Table Flooding DoS | P1 | both | high | High-rate CoT flood or unauth route creation (CVE-2022-25508). |
| [IMP-009](../techniques/TAK-IMP-009-rogue-video-feed/) | Rogue / Malformed Video-Feed Registration | P2 | attack-only | low | Repoint an ISR/RTSP feed at attacker infra, or corrupt the feed catalog. |

## Identity & Comms — Deception / Collection (`TAK-DEC`)
Impersonation exploiting the decoupling of cert identity from self-asserted callsign/uid/group, including GeoChat.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [DEC-001](../techniques/TAK-DEC-001-callsign-uid-impersonation/) | Callsign / UID / Group Impersonation | P1 | both | med | Assert another operator's callsign/uid/group; the root identity weakness. |
| [DEC-002](../techniques/TAK-DEC-002-geochat-impersonation/) | GeoChat Impersonation | P1 | both | med | Forge GeoChat as another sender; issue false orders or malicious links. |

## Defense Evasion (`TAK-EVA`)
Hiding origin, downgrading auth posture, or evading content inspection while operating with legitimate access.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [EVA-001](../techniques/TAK-EVA-001-rogue-client-fingerprint/) | Rogue / Third-Party Client Fingerprint | P1 | both | med | Use `pytak`/`goatak`/custom over mTLS instead of genuine ATAK. |
| [EVA-002](../techniques/TAK-EVA-002-oversized-detail-injection/) | Oversized / Abusive Detail-Extension Injection | P1 | attack-only | low | Abuse 'lax' `detail` validation for DoS / attribution-obscuring payloads. |
| [EVA-003](../techniques/TAK-EVA-003-connector-hardening-downgrade/) | Connector Hardening Downgrade | P3 | both | med | Flip `CoreConfig` connector flags to re-expose UIs / weaken auth. |

## Persistence (`TAK-PER`)
Durable footholds via config, certs, packages, federation, or plugins.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [PER-001](../techniques/TAK-PER-001-rogue-cert-issuance/) | Rogue Client-Certificate Issuance | P2 | both | med | Mint trusted client certs via 8446 signing — survives password resets. |
| [PER-002](../techniques/TAK-PER-002-malicious-datapackage-push/) | Malicious Data-Package / Preference Push | P2 | both | med | Auto-importing/`onReceiveDelete` package propagates to all subscribers. |
| [PER-003](../techniques/TAK-PER-003-missionupload-path-traversal/) | Missionupload Path-Traversal → RCE | P1 | both | high | `../` in `missionupload` writes a web shell (FTS #293 / CVE-2022-25511). |
| [PER-004](../techniques/TAK-PER-004-forged-cookie-admin-takeover/) | Forged-Cookie Admin Takeover | P3 | both | high | Hardcoded Flask `SECRET_KEY` forges admin cookies (CVE-2022-25510/-25512). |
| [PER-005](../techniques/TAK-PER-005-mission-plugin-persistence/) | Mission & Plugin Persistence | P3 | both | med | Disruption-tolerant mission replay / malicious plugin jar re-arms on restart. |
| [PER-006](../techniques/TAK-PER-006-user-group-acl-manipulation/) | User / Group / Role / ACL Manipulation | P3 | both | med | Promote a principal or widen group access via UserManager/CoreConfig. |

## Lateral Movement / Command & Control (`TAK-CMD`)
Pivoting across servers and federation boundaries; rogue infrastructure that relays the feed.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [CMD-001](../techniques/TAK-CMD-001-rogue-relay-server/) | Rogue / Relay TAK Server Insertion | P3 | both | med | Stand up a rogue server and lure clients, or relay against the real one. |
| [CMD-002](../techniques/TAK-CMD-002-rogue-federation-peer/) | Rogue Outbound Federation Peer | P4 | both | med | Federate to an attacker server; SA streams out, fabricated tracks stream in. |
| [CMD-003](../techniques/TAK-CMD-003-federated-group-mapping-abuse/) | Federated Group-Mapping Abuse | P4 | detection-only | low | Relabel injected/federated data into a trusted local group. |

## Privilege Escalation / Credential Access (`TAK-PRV`)
Escalating to management-plane control or harvesting credentials.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [PRV-001](../techniques/TAK-PRV-001-authenticateuser-sqli/) | SQLi on `/AuthenticateUser` | P1 | both | high | FTS-UI 1.9.8 auth bypass + credential dump (CVE-2022-25506). |
| [PRV-002](../techniques/TAK-PRV-002-callsign-stored-xss/) | Stored XSS via Callsign | P1 | both | high | JS in a callsign executes in operator consoles (CVE-2022-25507). |
| [PRV-003](../techniques/TAK-PRV-003-rogue-server-truststore-mitm/) | Rogue Server / Truststore MITM | P0 | both | med | Weak truststore validation lets a rogue server harvest certs/creds. |

## Stale-time & Replay (`TAK-RPL`)
Abuse of CoT temporal fields to resurrect, persist, or backdate state.

| ID | Technique | Pos | Cov | Det | Summary |
|---|---|---|---|---|---|
| [RPL-001](../techniques/TAK-RPL-001-stale-replay-ghost-persistence/) | Stale-CoT Replay / Ghost Persistence | P1 | both | med | Re-emit captured CoT with `stale` pushed forward to pin a phantom track. |

---

## Crosswalk to MITRE ATT&CK

TAK-ATK tactics map loosely onto ATT&CK Enterprise/ICS tactics; the mapping is
approximate because TAK's asset is *trust in a shared picture*, which ATT&CK's
IT-centric model does not name directly.

| TAK-ATK tactic | Closest ATT&CK tactic(s) |
|---|---|
| Reconnaissance / Discovery | Discovery (TA0007), Reconnaissance (TA0043) |
| Collection / Exfiltration | Collection (TA0009), Exfiltration (TA0010) |
| Deception / Impact (COP) | Impact (TA0040) — esp. *Data Manipulation* (T1565); ICS *Spoof Reporting Message* (T0856), *Manipulation of View* (T0832) |
| Identity & Comms | Impact (TA0040), Collection (TA0009) |
| Defense Evasion | Defense Evasion (TA0005) |
| Persistence | Persistence (TA0003) |
| Lateral Movement / C2 | Lateral Movement (TA0008), Command and Control (TA0011) |
| PrivEsc / Cred Access | Privilege Escalation (TA0004), Credential Access (TA0006) |
| Stale-time & Replay | Impact (TA0040); ICS *Spoof Reporting Message* (T0856) |

The ICS techniques **Spoof Reporting Message (T0856)** and **Manipulation of
View (T0832)** are the tightest analogues to the core CoT-injection family.

---

## Known gaps / candidate techniques (future work)

Misuse classes that are in scope but do not yet have a full technique page.
Contributions welcome ([`../CONTRIBUTING.md`](../CONTRIBUTING.md)):

- **Attachment / EUD-file abuse** — malicious files pushed via enterprise-sync
  mission attachments (distinct from the `.pref`/package path in [TAK-PER-002](../techniques/TAK-PER-002-malicious-datapackage-push/)).
- **KML / GeoJSON / map-source reference injection** — network-link or map-tile
  references pointing clients at attacker infrastructure.
- **WebTAK / API token theft & reuse** — session/API-token capture beyond the
  FreeTAKServer cookie case ([TAK-PER-004](../techniques/TAK-PER-004-forged-cookie-admin-takeover/)).
- **Data-package / plugin supply-chain signing** — unsigned package and plugin
  trust ([TAK-PER-002](../techniques/TAK-PER-002-malicious-datapackage-push/), [TAK-PER-005](../techniques/TAK-PER-005-mission-plugin-persistence/)).
- **Mesh `TakControl` version-downgrade** — forcing protocol v0 on the mesh path.
- **Clock / time-field manipulation** beyond replay ([TAK-RPL-001](../techniques/TAK-RPL-001-stale-replay-ghost-persistence/)).
