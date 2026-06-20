# tools/ — research substrate (dependency-free)

Stdlib-only Python (3.8+) that turns the technique catalog into something you can
*run*. These are **telemetry/research primitives and an illustrative detector
demo**, not production detection rules — per the project's choice, productionizing
detection is left to the implementer (see [`../docs/DETECTION-THEMES.md`](../docs/DETECTION-THEMES.md)).

| File | What it is |
|---|---|
| `takatk/cot.py` | Build defanged CoT and **parse CoT XML into the normalized record** from [`../docs/TELEMETRY.md`](../docs/TELEMETRY.md) (`uid, type, affiliation, dimension, how, lat/lon/…, callsign, group, track, stale_minus_time_s, chat_sender, link_uid, …`). Plus `great_circle_m`, `affiliation_of`, `dimension_of`. |
| `gen_corpus.py` | Generate a deterministic **labeled benign-vs-malicious CoT corpus** → [`../datasets/`](../datasets/). Fills a documented open gap (no public labeled CoT dataset). |
| `detect_demo.py` | **Reference detector demo** — runs the corpus through four themes (T1 cert↔identity binding, T2 kinematics, T8 stale/replay, R off-roster) and reports per-technique detection. Illustrative; exits non-zero if it regresses (CI guard). |

## Run it

```bash
python3 tools/gen_corpus.py        # writes datasets/corpus.jsonl
python3 tools/detect_demo.py       # PASS = every technique caught, 0 benign FP
```

Expected output ends with `RESULT: PASS — every technique detected, no benign
false positives`. Note that **TAK-IMP-004 (teleport) is caught by kinematics +
off-roster but *not* by cert-binding** — a deliberate demonstration that no single
detection theme is sufficient; you need the layered model.

## Why this exists

It closes the loop the rest of the repo describes: **inject → normalize → detect.**
A technique page tells you the observable artifacts and the conceptual detection;
`takatk.parse_event` gives you the normalized record those detections run on;
`gen_corpus.py` gives you labeled data; `detect_demo.py` shows two flagship themes
actually firing on it. From here, port a theme to your own SIEM/IDS over real
captured telemetry.

## Caveats

- The corpus is **fully synthetic and defanged** — it validates detector *logic*,
  not real-world false-positive rates. Real PLI has GNSS jitter, reconnects, role
  changes, and sensor-bridge feeds that a production detector must survive (the
  technique pages' *Confounders* sections enumerate these).
- The demo's clean PASS reflects an easy, separable synthetic set. Treat it as a
  unit test of the methodology, not a benchmark.
