"""按当前安全公告识别和停发受影响的发行件。"""

import json

from . import catalog, detect, package, policy, release
from .input import digest, encode, fields, hash_record, identifier, integer, need, text


def _components_for(desk, bundle, channel, rule, notice, feed, name):
    result = detect.evaluate({"digest": ""}, bundle, channel, rule, feed, [notice], name)
    return sorted(finding["id"] for finding in result["findings"]
                  if finding["category"] == "component-advisory")


def _active(desk, channel, rule, notice, feed):
    result = []
    for row in desk.rows(
        "SELECT * FROM releases WHERE channel=? AND retired_at IS NULL ORDER BY package",
        channel,
    ):
        content = json.loads(row["body"])
        pkg, bundle = package.load(desk, content["package"], content["revision"])
        affected = {}
        for item in content["plans"]:
            hits = _components_for(desk, bundle, channel, rule, notice, feed, item["plan"])
            if hits:
                affected[item["plan"]] = hits
        unknown = {}
        for name in content["unknown_plans"]:
            hits = _components_for(desk, bundle, channel, rule, notice, feed, name)
            if hits:
                unknown[name] = hits
        if affected or unknown:
            findings = sorted({key for hits in affected.values() for key in hits}
                              | {key for hits in unknown.values() for key in hits})
            result.append({
                "id": row["id"],
                "package": row["package"],
                "revision": content["revision"],
                "issued_at": row["issued_at"],
                "release_digest": row["digest"],
                "findings": findings,
                "affected_plans": sorted(affected),
                "unknown_affected_plans": sorted(unknown),
                "status": "affected" if affected else "indeterminate",
            })
    return result


def _target(desk, actor, body):
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    rule = policy.read(desk, channel)
    current = catalog.head(desk)
    need(current is not None, "missing", "没有可用公告")
    wanted = identifier(body["advisory"], "公告")
    notice = next((item for item in catalog.as_of(desk, current["sequence"]) if item["id"] == wanted), None)
    need(notice is not None and notice["status"] == "active", "missing", "该公告当前未生效")
    targets = _active(desk, channel, rule, notice, current)
    exact = {
        "channel": channel,
        "advisory": wanted,
        "notice_revision": notice["revision"],
        "feed": current["digest"],
        "policy": hash_record(rule),
        "targets": targets,
    }
    return exact


def preview(desk, actor, _at, body):
    fields(body, ("channel", "advisory"))
    target = _target(desk, actor, body)
    return {**target, "evidence": hash_record(target)}


def withdraw(desk, actor, at, body):
    fields(body, ("id", "channel", "advisory", "expected", "reason"))
    id_value = identifier(body["id"], "限制编号")
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    requested = {
        "channel": channel,
        "advisory": identifier(body["advisory"], "公告"),
        "expected": digest(body["expected"], "对象范围核验摘要"),
        "reason": text(body["reason"], "停发理由"),
    }
    previous = desk.row("SELECT * FROM campaigns WHERE id=?", id_value)
    if previous:
        need(previous["actor"] == actor.id and previous["request"] == encode(requested),
             "conflict", "此限制编号已用于其他范围或经办")
        return {**json.loads(previous["result"]), "replayed": True}
    candidates = _target(desk, actor, requested)
    need(hash_record(candidates) == requested["expected"],
         "conflict", "公告或受影响的发布范围已经变化")
    entries = candidates["targets"]
    need(entries, "missing", "没有符合公告的待处置发布件")
    need(all(at >= item["issued_at"] for item in entries), "time", "停发不能早于原发行")
    for item in entries:
        release.revoke(desk, actor, at, {"id": item["id"], "reason": requested["reason"]})
    outcome = {
        "id": id_value,
        "advisory": candidates["advisory"],
        "notice_revision": candidates["notice_revision"],
        "channel": candidates["channel"],
        "evidence": requested["expected"],
        "targets": entries,
        "retired_at": at,
    }
    desk.change("INSERT INTO campaigns VALUES (?,?,?,?,?)",
                id_value, channel, actor.id, encode(requested), encode(outcome))
    desk.event(actor, at, "withdraw-affected", id_value,
               channel=channel, advisory=requested["advisory"], count=len(entries))
    return {**outcome, "replayed": False}


def status(desk, actor, at, body):
    fields(body, ("id",))
    id_value = identifier(body["id"], "限制编号")
    row = desk.find("SELECT * FROM campaigns WHERE id=?", (id_value,), "公告停发记录")
    actor.require_scope(row["channel"])
    outcome = json.loads(row["result"])
    replacements = []
    for target in outcome["targets"]:
        fresh = desk.row(
            "SELECT id,digest,channel,scan FROM releases WHERE channel=? AND package=? AND retired_at IS NULL",
            row["channel"], target["package"],
        )
        if fresh is None:
            continue
        current = release.check(desk, actor, at, {"id": fresh["id"]})
        replacements.append({
            "package": target["package"],
            "retired": target["id"],
            "candidate": fresh["id"],
            "digest": fresh["digest"],
            "deliverable": current["active"],
        })
    return {**outcome, "replacements": replacements}


def page(desk, actor, _at, body):
    fields(body, ("channel",), ("after", "limit"))
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    policy.read(desk, channel)
    limit = integer(body.get("limit", 20), "停发事项数量", 1, 100)
    after = identifier(body["after"], "停发事项游标") if "after" in body else ""
    rows = desk.rows("SELECT id,result FROM campaigns WHERE channel=? AND id>? ORDER BY id LIMIT ?",
                     channel, after, limit + 1)
    items = []
    for row in rows[:limit]:
        content = json.loads(row["result"])
        items.append({
            "id": row["id"],
            "advisory": content["advisory"],
            "revision": content["notice_revision"],
            "retired_at": content["retired_at"],
            "total": len(content["targets"]),
        })
    return {"channel": channel, "items": items, "next": items[-1]["id"] if len(rows) > limit else None}
