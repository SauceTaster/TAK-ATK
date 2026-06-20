# Lab injectors

**LAB USE ONLY.** Read [`../../docs/ETHICS-AND-AUTHORIZATION.md`](../../docs/ETHICS-AND-AUTHORIZATION.md)
first. These reproduce the canonical post-compromise CoT misuse primitives
against a **local** TAK server (see [`../README.md`](../README.md)) so you can
capture telemetry and validate the detections in
[`../../docs/DETECTION-THEMES.md`](../../docs/DETECTION-THEMES.md).

`cot_inject.py` is **stdlib-only** (Python 3.8+, no pip needed). It targets
`127.0.0.1` by default and **refuses non-private targets** unless you pass both
`--allow-remote` and `--i-have-authorization`. It is deliberately loud — it does
not scan, mass-target, or evade detection.

## Usage

```bash
# See the CoT with NO server (safe, offline) — print the events and exit:
python3 cot_inject.py --dry-run ghost --count 5 --hostile

# Plaintext lab listener (e.g. taky / FTS on 8088) — easiest to start and to sniff:
python3 cot_inject.py --no-tls --port 8088 ghost --count 5 --hostile

# mTLS on 8089, VERIFIED against your lab CA (preferred — drop --insecure):
python3 cot_inject.py --port 8089 --cert client.pem --key client.key --cafile ca.pem pli

# mTLS when you can't supply the CA — skip verification (lab only, do not combine with --cafile):
python3 cot_inject.py --port 8089 --cert client.pem --key client.key --insecure pli
```

Flags are **position-independent** (before or after the subcommand). `--dry-run`
prints events and connects to nothing. The tool **refuses non-private targets**
(IPv4/IPv6) unless you pass `--allow-remote --i-have-authorization`. Use `--cafile`
(verified) *or* `--insecure` (unverified) — not both; `--insecure` disables the CA check entirely.

| Subcommand | Technique | What it sends |
|---|---|---|
| `pli` | — (benign baseline) | A normal friendly position report. Use it to generate "benign" traffic for a labeled corpus. |
| `ghost --count N [--hostile]` | [`TAK-IMP-002`](../../techniques/TAK-IMP-002-ghost-unit-injection/) | N fabricated units not on the roster. |
| `hijack --target-uid U` | [`TAK-IMP-001`](../../techniques/TAK-IMP-001-uid-hijack-position-overwrite/) | Overwrites uid `U`'s position (last-write-wins). |
| `affiliation --target-uid U [--new-type a-h-G]` | [`TAK-IMP-003`](../../techniques/TAK-IMP-003-affiliation-flip/) | Re-emits `U` with a flipped affiliation. |
| `delete --target-uid U` | [`TAK-IMP-005`](../../techniques/TAK-IMP-005-forced-marker-removal/) | `t-x-d-d` force-delete of item `U`. |
| `emergency --kind {911,tic,pan,cancel}` | [`TAK-IMP-006`](../../techniques/TAK-IMP-006-forged-emergency-beacon/) | Forged emergency beacon or false cancel. |
| `chat --spoof CALLSIGN --text "..."` | [`TAK-DEC-002`](../../techniques/TAK-DEC-002-geochat-impersonation/) | GeoChat impersonating another sender. |
| `replay --uid U --stale-s 86400` | [`TAK-RPL-001`](../../techniques/TAK-RPL-001-stale-replay-ghost-persistence/) | Pins a ghost track by pushing `stale` far out. |

## The detection loop

1. Capture: tail the server's CoT store / logs and/or run `tcpdump`/Zeek on the
   lab segment ([`../../docs/TELEMETRY.md`](../../docs/TELEMETRY.md)).
2. Inject: run a `pli` baseline, then a misuse primitive.
3. Label: the injector's events use obvious markers (`GHOST-*`, `LAB-*`,
   `__forcedelete`) — keep a `benign/` vs `malicious/` split for a labeled corpus.
4. Detect: port the conceptual logic from the technique page to a query/rule over
   your captured data and measure true/false positives.

## Going further (protobuf / mesh)

`cot_inject.py` speaks legacy CoT **XML** for transparency. For TAK Protocol v1
Protobuf (stream `0xbf <varint>`) or mesh multicast (`239.2.3.1:6969`,
`0xbf 0x01 0xbf`), use [`pytak`](https://github.com/snstac/pytak) +
[`takproto`](https://takproto.readthedocs.io/) or
[`node-CoT`](https://github.com/dfpc-coe/node-CoT) — see
[`requirements-optional.txt`](requirements-optional.txt). The detection themes
are identical; only the framing changes.
