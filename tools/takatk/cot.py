"""CoT build / parse / normalize — stdlib only.

The parser turns a CoT 2.0 XML event into the flat "normalized CoT record" from
docs/TELEMETRY.md, which is the substrate the detection themes reason over. The
builder produces defanged lab events for the corpus generator. Neither performs
detection.
"""
from __future__ import annotations

import datetime as dt
import math
import xml.etree.ElementTree as ET

# The detection-relevant projection of a CoT event (see docs/TELEMETRY.md).
NORMALIZED_FIELDS = [
    "uid", "type", "affiliation", "dimension", "how",
    "lat", "lon", "hae", "ce", "le",
    "time", "start", "stale", "stale_minus_time_s",
    "callsign", "group",
    "track_course", "track_speed",
    "detail_size", "detail_namespaces",
    "chat_sender", "link_uid",
]


def _iso(offset_s: float = 0.0, base: "dt.datetime | None" = None) -> str:
    base = base or dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    return (base + dt.timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def affiliation_of(cot_type: str) -> "str | None":
    """Affiliation char for atom types: a-<aff>-<dim>-...  -> f/h/n/u/p/s."""
    p = (cot_type or "").split("-")
    if len(p) >= 2 and p[0] == "a":
        return p[1]
    return None


def dimension_of(cot_type: str) -> "str | None":
    """Battle dimension char for atom types: a-<aff>-<dim>-... -> G/A/S/U/P."""
    p = (cot_type or "").split("-")
    if len(p) >= 3 and p[0] == "a":
        return p[2]
    return None


def great_circle_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Haversine great-circle distance in metres."""
    r = 6371008.8
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def _parse_iso(s: "str | None") -> "dt.datetime | None":
    if not s:
        return None
    try:
        return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        try:
            return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None


def build_event(uid, cot_type, lat, lon, *, hae="100.0", how="m-g",
                time_offset=0.0, stale_s=120, ce="9.0", le="9.0",
                callsign=None, group="Cyan", track=None, chat_sender=None,
                link_uid=None, extra_detail="", base_time=None) -> str:
    """Build one defanged CoT 2.0 XML event string. All inputs caller-supplied."""
    t = _iso(time_offset, base_time)
    detail = []
    if callsign:
        detail.append(f'<contact callsign="{callsign}" endpoint="*:-1:stcp"/>')
    if group:
        detail.append(f'<__group name="{group}" role="Team Member"/>')
    if track is not None:
        detail.append(f'<track course="{track[0]}" speed="{track[1]}"/>')
    if chat_sender:
        detail.append(f'<__chat senderCallsign="{chat_sender}" id="All Chat Rooms">'
                      f'<chatgrp uid0="{chat_sender}" id="All Chat Rooms"/></__chat>')
    if link_uid:
        detail.append(f'<link uid="{link_uid}" type="a-f-G-U-C" relation="p-p"/>')
    detail.append(extra_detail)
    return (
        f'<event version="2.0" uid="{uid}" type="{cot_type}" how="{how}" '
        f'time="{t}" start="{t}" stale="{_iso(time_offset + stale_s, base_time)}">'
        f'<point lat="{lat}" lon="{lon}" hae="{hae}" ce="{ce}" le="{le}"/>'
        f'<detail>{"".join(detail)}</detail></event>'
    )


def parse_event(xml: "str | bytes") -> dict:
    """Parse a CoT XML event into the normalized record (docs/TELEMETRY.md)."""
    root = ET.fromstring(xml)
    if root.tag != "event":
        raise ValueError(f"not a CoT <event> (got <{root.tag}>)")
    a = root.attrib
    rec = {k: None for k in NORMALIZED_FIELDS}
    rec["uid"] = a.get("uid")
    rec["type"] = a.get("type")
    rec["how"] = a.get("how")
    rec["time"] = a.get("time")
    rec["start"] = a.get("start")
    rec["stale"] = a.get("stale")
    rec["affiliation"] = affiliation_of(a.get("type", ""))
    rec["dimension"] = dimension_of(a.get("type", ""))

    pt = root.find("point")
    if pt is not None:
        for f in ("lat", "lon", "hae", "ce", "le"):
            v = pt.attrib.get(f)
            rec[f] = float(v) if v not in (None, "") else None

    t0, t2 = _parse_iso(rec["time"]), _parse_iso(rec["stale"])
    if t0 and t2:
        rec["stale_minus_time_s"] = (t2 - t0).total_seconds()

    detail = root.find("detail")
    if detail is not None:
        # raw size + the set of (possibly namespaced/extension) child tags
        rec["detail_size"] = len(ET.tostring(detail, encoding="unicode"))
        rec["detail_namespaces"] = sorted({c.tag for c in detail})
        contact = detail.find("contact")
        if contact is not None:
            rec["callsign"] = contact.attrib.get("callsign")
        grp = detail.find("__group")
        if grp is not None:
            rec["group"] = grp.attrib.get("name")
        trk = detail.find("track")
        if trk is not None:
            rec["track_course"] = _f(trk.attrib.get("course"))
            rec["track_speed"] = _f(trk.attrib.get("speed"))
        chat = detail.find("__chat")
        if chat is not None:
            rec["chat_sender"] = chat.attrib.get("senderCallsign")
        link = detail.find("link")
        if link is not None:
            rec["link_uid"] = link.attrib.get("uid")
    else:
        rec["detail_size"] = 0
        rec["detail_namespaces"] = []
    return rec


def _f(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None
