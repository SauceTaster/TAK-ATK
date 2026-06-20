#!/usr/bin/env python3
"""Reference detector DEMO over the labeled corpus — ILLUSTRATIVE, NOT A SHIPPED RULE SET.

This is a worked end-to-end demonstration of the methodology in
docs/DETECTION-THEMES.md: take normalized CoT (with the cert context the payload
omits) and apply four conceptual themes. Per the project's choice, production
detections are left to the implementer; this exists to prove the
inject -> normalize -> detect thesis and to give CI something to assert.

  T1  cert <-> callsign/UID binding   (the flagship)
  T2  kinematic plausibility per uid
  T8  replay / stale-time anomaly
  R   off-roster atom (ghost)         (roster/rate family)

Usage:  python3 tools/detect_demo.py [corpus.jsonl]
Exit non-zero if it fails to detect every malicious technique or fires on benign
(so CI catches regressions in the demo).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from takatk import great_circle_m  # noqa: E402

MAX_SPEED_MS = {"G": 20.0, "A": 350.0, "S": 20.0, "U": 10.0, "P": 8000.0}  # per dimension
STALE_NORM_S = 1800.0   # anything valid for >30 min is suspicious vs the ~2 min norm


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def build_baseline(records):
    """Ownership baseline from BENIGN traffic only (what a detector would learn)."""
    uid_owner, roster = {}, set()
    for r in records:
        if r["label"] != "benign":
            continue
        ev = r["event"]
        uid_owner[ev["uid"]] = r["cert_cn"]
        roster.add(ev["uid"])
    return uid_owner, roster


def detect(records, uid_owner, roster):
    """Return {record_index: set(theme_codes)} for every flagged event."""
    flags = {}

    def flag(i, code):
        flags.setdefault(i, set()).add(code)

    # T1 — cert <-> identity binding. Convention: a cert's legitimate callsign == its CN.
    for i, r in enumerate(records):
        ev, cn = r["event"], r["cert_cn"]
        if ev.get("uid") in uid_owner and uid_owner[ev["uid"]] != cn:
            flag(i, "T1")                                   # uid owned by another cert
        if ev.get("callsign") and ev["callsign"] != cn:
            flag(i, "T1")                                   # asserting a foreign callsign
        if ev.get("chat_sender") and ev["chat_sender"] != cn:
            flag(i, "T1")                                   # GeoChat as someone else
        if ev.get("link_uid") in uid_owner and uid_owner[ev["link_uid"]] != cn:
            flag(i, "T1")                                   # cross-actor delete/link

    # T2 — kinematic plausibility per uid (time-ordered).
    by_uid = {}
    for i, r in enumerate(records):
        ev = r["event"]
        if ev.get("lat") is None or not ev.get("time"):
            continue
        by_uid.setdefault(ev["uid"], []).append((ev["time"], i, ev))
    for uid, seq in by_uid.items():
        seq.sort(key=lambda x: x[0])
        for (t0, _, a), (t1, j, b) in zip(seq, seq[1:]):
            import datetime as dt
            d0 = dt.datetime.strptime(t0, "%Y-%m-%dT%H:%M:%SZ")
            d1 = dt.datetime.strptime(t1, "%Y-%m-%dT%H:%M:%SZ")
            secs = (d1 - d0).total_seconds()
            if secs <= 0:
                continue
            v = great_circle_m(a["lat"], a["lon"], b["lat"], b["lon"]) / secs
            ceiling = MAX_SPEED_MS.get(b.get("dimension") or "G", 20.0)
            if v > ceiling * 1.5:        # 50% margin over the per-type ceiling
                flag(j, "T2")

    # T8 — replay / stale-time anomaly.
    for i, r in enumerate(records):
        smt = r["event"].get("stale_minus_time_s")
        if smt is not None and smt > STALE_NORM_S:
            flag(i, "T8")

    # R — off-roster atom (ghost): an a-* entity whose uid was never enrolled.
    for i, r in enumerate(records):
        ev = r["event"]
        if (ev.get("type") or "").startswith("a-") and ev["uid"] not in roster:
            flag(i, "R")
    return flags


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(__file__), "..", "datasets", "corpus.jsonl")
    path = os.path.normpath(path)
    if not os.path.exists(path):
        sys.exit(f"corpus not found: {path}\nRun: python3 tools/gen_corpus.py")
    records = load(path)
    uid_owner, roster = build_baseline(records)
    flags = detect(records, uid_owner, roster)

    # Per-technique: was at least one of its events flagged, and by which themes?
    techniques = {}
    benign_fp = 0
    for i, r in enumerate(records):
        hit = flags.get(i, set())
        if r["label"] == "malicious":
            t = techniques.setdefault(r["technique"], {"events": 0, "caught": 0, "themes": set()})
            t["events"] += 1
            if hit:
                t["caught"] += 1
                t["themes"] |= hit
        elif hit:
            benign_fp += 1

    print("TAK-ATK reference detector demo  (ILLUSTRATIVE — not production rules)")
    print("=" * 68)
    print(f"{'technique':<14}{'events':>7}{'caught':>8}   themes")
    missed = []
    for tid in sorted(techniques):
        t = techniques[tid]
        if t["caught"] < t["events"]:
            missed.append(tid)
        print(f"{tid:<14}{t['events']:>7}{t['caught']:>8}   {','.join(sorted(t['themes']))}")
    print("-" * 68)
    print(f"benign events:       {sum(1 for r in records if r['label']=='benign')}"
          f"   false positives: {benign_fp}")
    print("themes: T1 cert/identity binding | T2 kinematics | T8 stale/replay | R off-roster")

    ok = not missed and benign_fp == 0
    print("\nRESULT:", "PASS — every technique detected, no benign false positives"
          if ok else f"FAIL — missed={missed} benign_fp={benign_fp}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
