"""供渠道经办和审计人员查询办事证据。"""

import json

from . import catalog, detect, package, policy, release
from .input import choose, digest, fields, identifier, integer, need


def review_queue(desk, actor, at, body):
    fields(body, ("channel",), ("limit", "after", "stage"))
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    policy.read(desk, channel)
    after = identifier(body["after"], "包游标") if "after" in body else ""
    limit = integer(body.get("limit", 30), "页长度", 1, 100)
    stage = body.get("stage")
    if stage is not None:
        choose(stage, ("stale", "blocked", "ready", "issued"), "审查阶段")
    rows = desk.rows("""
        WITH newest AS (
            SELECT s.*, ROW_NUMBER() OVER (
                PARTITION BY package,plan ORDER BY package_revision DESC,checked_at DESC,id DESC
            ) AS rank
            FROM scans AS s WHERE channel=? AND package>?
        )
        SELECT * FROM newest WHERE rank=1 ORDER BY package,plan
    """, channel, after)
    collected = []
    for row in rows:
        state = release.assess(desk, row, at)
        emission = desk.row("""
            SELECT id,digest,scan,body FROM releases
            WHERE package=? AND channel=? AND retired_at IS NULL
        """, row["package"], row["channel"])
        released = set()
        if emission is not None:
            content = json.loads(emission["body"])
            if content["revision"] == row["package_revision"]:
                released = set(json.loads(emission["body"])["plans"])
            else:
                emission = None
        if state["stale_reasons"]:
            label = "stale"
        elif not state["eligible"]:
            label = "blocked"
        elif emission and row["plan"] in released:
            current = release.check(desk, actor, at, {"id": emission["id"]})
            label = "issued" if current["active"] else "ready"
        else:
            label = "ready"
        if stage is not None and stage != label:
            continue
        collected.append({
            "package": row["package"],
            "revision": row["package_revision"],
            "plan": row["plan"],
            "scan": row["id"],
            "checked_at": row["checked_at"],
            "stage": label,
            "complete": state["plan_complete"],
            "blocking_count": len(state["blocking"]),
            "stale_reasons": state["stale_reasons"],
            "previous_release": emission["id"] if emission else None,
        })
        if len(collected) > limit:
            break
    items = collected[:limit]
    return {"channel": channel, "items": items,
            "next": items[-1]["package"] if len(collected) > limit else None}


def finding_queue(desk, actor, at, body):
    fields(body, ("scan",), ("severity", "after", "limit", "blocking"))
    scan = detect.details(desk, actor, body["scan"])
    after = digest(body["after"], "发现游标") if "after" in body else ""
    limit = integer(body.get("limit", 40), "发现页长度", 1, 100)
    severity = body.get("severity")
    if severity is not None:
        choose(severity, catalog.LEVELS, "发现严重程度")
    blocking = body.get("blocking")
    need(blocking is None or type(blocking) is bool, "format", "是否阻断应为布尔值")
    status = {result["finding"]: result for result in release.assess(desk, scan, at)["decisions"]}
    data = []
    for row in desk.rows("SELECT id,body FROM finding_rows WHERE scan=? AND id>? ORDER BY id", scan["id"], after):
        finding = json.loads(row["body"])
        if severity is not None and finding["severity"] != severity:
            continue
        if blocking is not None and (row["id"] in status and status[row["id"]]["state"] not in {"notice", "excepted"}) != blocking:
            continue
        data.append({**finding, "disposition": status[row["id"]]})
        if len(data) > limit:
            break
    items = data[:limit]
    return {"scan": scan["id"], "items": items, "after": items[-1]["id"] if len(data) > limit else None}


def release_history(desk, actor, at, body):
    fields(body, ("channel", "package"), ("before", "limit"))
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    package_id = identifier(body["package"], "发行包")
    limit = integer(body.get("limit", 30), "发布历史页长度", 1, 100)
    when = 2**53 - 1
    ref = ""
    if "before" in body:
        boundary = fields(body["before"], ("time", "id"))
        when = integer(boundary["time"], "历史游标时点")
        ref = identifier(boundary["id"], "发布件")
    rows = desk.rows("""
        SELECT * FROM releases WHERE channel=? AND package=? AND (issued_at<? OR (issued_at=? AND id<?))
        ORDER BY issued_at DESC,id DESC LIMIT ?
    """, channel, package_id, when, when, ref, limit + 1)
    items = []
    for row in rows[:limit]:
        data = json.loads(row["body"])
        live = release.check(desk, actor, at, {"id": row["id"]}) if row["retired_at"] is None else None
        items.append({
            "id": row["id"],
            "revision": data["revision"],
            "digest": row["digest"],
            "issued_at": row["issued_at"],
            "retired_at": row["retired_at"],
            "retired_reason": row["retired_reason"],
            "active": live["active"] if live else False,
            "files": len(data["files"]),
            "plans": [entry["plan"] for entry in data["plans"]],
            "unknown_plans": data["unknown_plans"],
        })
    cursor = {"time": items[-1]["issued_at"], "id": items[-1]["id"]} if len(rows) > limit else None
    return {"channel": channel, "package": package_id, "items": items, "before": cursor}


def series(desk, actor, _at, body):
    fields(body, ("package", "channel"), ("below", "limit"))
    id_value = identifier(body["package"], "发行包")
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    policy.read(desk, channel)
    limit = integer(body.get("limit", 30), "页长度", 1, 100)
    below = integer(body.get("below", 2**53 - 1), "版次游标", 1)
    revisions = []
    for row in desk.rows("SELECT * FROM packages WHERE id=? AND revision<? ORDER BY revision DESC", id_value, below):
        data = json.loads(row["body"])
        if channel not in data["routes"]:
            continue
        count = desk.scalar("SELECT COUNT(*) FROM scans WHERE package=? AND channel=? AND package_revision=?",
                            id_value, channel, row["revision"])
        available = package.plans(data["routes"][channel])
        revisions.append({
            "revision": row["revision"],
            "digest": row["digest"],
            "parent": data["parent"],
            "received_at": row["received_at"],
            "scan_count": count,
            "plans": sorted(available),
            "unverified_plans": sorted(name for name, item in available.items() if not item["complete"]),
            "route_assets": len(package.visible_assets(data, channel)),
        })
        if len(revisions) > limit:
            break
    return {"package": id_value, "channel": channel, "items": revisions[:limit],
            "below": revisions[limit - 1]["revision"] if len(revisions) > limit else None}
