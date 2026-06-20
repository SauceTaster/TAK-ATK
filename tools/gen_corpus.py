#!/usr/bin/env python3
"""Generate a small LABELED benign-vs-malicious CoT corpus.

Fills one of the documented open gaps (docs/PRIOR-ART.md): there is no public
labeled CoT dataset. This produces a deterministic, fully-synthetic, defanged one
you can run detectors against. Output: JSON-lines, one record per event:

    {"label": "benign|malicious", "technique": "<id|pli>",
     "cert_cn": "<sending cert CN>", "raw": "<cot xml>", "event": {<normalized>}}

`cert_cn` models the TLS client cert that carried the event — the context the CoT
payload omits and that detectors need (see docs/DETECTION-THEMES.md T1).

Usage:  python3 tools/gen_corpus.py [out.jsonl]   (default datasets/corpus.jsonl)
"""
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(__file__))
from takatk import build_event, parse_event  # noqa: E402

RNG = random.Random(1138)  # deterministic

# A small benign fleet: callsign == cert CN (deployment convention), each owns one uid.
FLEET = [
    {"callsign": "LAB-ALPHA", "uid": "ANDROID-a1a1a1a1", "lat": 12.3450, "lon": -98.7650},
    {"callsign": "LAB-BRAVO", "uid": "ANDROID-b2b2b2b2", "lat": 12.3500, "lon": -98.7600},
    {"callsign": "LAB-CHARLIE", "uid": "ANDROID-c3c3c3c3", "lat": 12.3400, "lon": -98.7700},
    {"callsign": "LAB-DELTA", "uid": "ANDROID-d4d4d4d4", "lat": 12.3550, "lon": -98.7550},
]
ATTACKER_CN = "LAB-ZULU"   # a (stolen) enrolled cert the adversary holds
STEP_S = 10                # seconds between position reports
N_STEPS = 12               # benign reports per unit


def rec(label, technique, cert_cn, raw):
    return {"label": label, "technique": technique, "cert_cn": cert_cn,
            "raw": raw, "event": parse_event(raw)}


def benign():
    out = []
    for u in FLEET:
        lat, lon = u["lat"], u["lon"]
        for i in range(N_STEPS):
            # plausible vehicle drift (~10 m/step) plus GPS jitter
            lat += 0.00008 + RNG.uniform(-0.00002, 0.00002)
            lon += 0.00005 + RNG.uniform(-0.00002, 0.00002)
            raw = build_event(u["uid"], "a-f-G-U-C", round(lat, 6), round(lon, 6),
                              how="m-g", time_offset=i * STEP_S, callsign=u["callsign"],
                              track=(90.0 + RNG.uniform(-5, 5), 2.0 + RNG.uniform(-0.5, 0.5)))
            out.append(rec("benign", "pli", u["callsign"], raw))
    return out


def malicious():
    out = []
    victim = FLEET[0]
    t = N_STEPS * STEP_S  # malicious activity begins after the benign window starts

    # TAK-IMP-001 UID hijack: attacker cert asserts the victim's uid, teleported far.
    out.append(rec("malicious", "TAK-IMP-001", ATTACKER_CN,
        build_event(victim["uid"], "a-f-G-U-C", 12.9000, -98.2000, how="m-g",
                    time_offset=t + 5, callsign=victim["callsign"], ce="80.0")))

    # TAK-IMP-002 Ghost units: brand-new off-roster hostile entities from attacker cert.
    for i in range(4):
        out.append(rec("malicious", "TAK-IMP-002", ATTACKER_CN,
            build_event(f"GHOST-{i:04d}", "a-h-G", 12.3460 + i * 0.001, -98.7640 + i * 0.001,
                        how="h-e", time_offset=t + 6 + i, callsign=f"LAB-GHOST-{i:04d}")))

    # TAK-IMP-003 Affiliation flip: re-emit victim uid as hostile.
    out.append(rec("malicious", "TAK-IMP-003", ATTACKER_CN,
        build_event(victim["uid"], "a-h-G", 12.3458, -98.7648, how="m-g",
                    time_offset=t + 12, callsign=victim["callsign"])))

    # TAK-IMP-004 Teleport: a fresh attacker-owned uid jumps impossibly between two points.
    out.append(rec("malicious", "TAK-IMP-004", ATTACKER_CN,
        build_event("LAB-ZULU-TRK", "a-f-G-U-C", 12.3460, -98.7640, how="m-g",
                    time_offset=t + 14, callsign="LAB-ZULU")))
    out.append(rec("malicious", "TAK-IMP-004", ATTACKER_CN,
        build_event("LAB-ZULU-TRK", "a-f-G-U-C", 13.6000, -97.4000, how="m-g",
                    time_offset=t + 24, callsign="LAB-ZULU", ce="90.0")))

    # TAK-IMP-005 Forced delete: t-x-d-d linking the victim uid (no ownership).
    out.append(rec("malicious", "TAK-IMP-005", ATTACKER_CN,
        build_event("DEL-deadbeef", "t-x-d-d", 0.0, 0.0, how="h-e",
                    time_offset=t + 16, link_uid=victim["uid"])))

    # TAK-IMP-006 Forged emergency: 911 beacon asserting the victim callsign.
    out.append(rec("malicious", "TAK-IMP-006", ATTACKER_CN,
        build_event(victim["callsign"], "b-a-o-tbl", 12.3458, -98.7648, how="h-e",
                    time_offset=t + 18, callsign=victim["callsign"])))

    # TAK-DEC-002 GeoChat impersonation: chat that claims to be from LAB-COMMAND.
    out.append(rec("malicious", "TAK-DEC-002", ATTACKER_CN,
        build_event("GeoChat.LAB-COMMAND.All.0001", "b-t-f", 12.3458, -98.7648, how="h-e",
                    time_offset=t + 20, chat_sender="LAB-COMMAND", link_uid="LAB-COMMAND")))

    # TAK-RPL-001 Stale replay: victim uid re-emitted with stale pushed a day out.
    out.append(rec("malicious", "TAK-RPL-001", ATTACKER_CN,
        build_event(victim["uid"], "a-f-G-U-C", 12.3457, -98.7647, how="m-g",
                    time_offset=t + 22, stale_s=86400, callsign=victim["callsign"])))
    return out


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(__file__), "..", "datasets", "corpus.jsonl")
    out_path = os.path.normpath(out_path)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    records = benign() + malicious()
    with open(out_path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    n_b = sum(1 for r in records if r["label"] == "benign")
    n_m = len(records) - n_b
    print(f"wrote {len(records)} events ({n_b} benign, {n_m} malicious) -> {out_path}")


if __name__ == "__main__":
    main()
