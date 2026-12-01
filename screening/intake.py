"""在一个事务中接收发行材料并检查相关渠道。"""

import json

from . import catalog, detect, package, policy
from .input import digest, encode, fields, hash_record, identifier, integer, need, sequence


def _scope(desk, actor, bundle, plans):
    wanted = {}
    used = set()
    for plan in sequence(plans, "关联扫描", minimum=1, limit=50):
        fields(plan, ("id", "channel", "policy"))
        channel = identifier(plan["channel"], "扫描渠道")
        scan_id = identifier(plan["id"], "扫描编号")
        revision = integer(plan["policy"], "策略版次", 1)
        need(channel in bundle["routes"], "scope", "扫描渠道未在发行包声明")
        need(channel not in wanted and scan_id not in used, "duplicate", "扫描渠道或编号重复")
        actor.require_scope(channel)
        wanted[channel] = {"id": scan_id, "policy": revision}
        used.add(scan_id)
    need(wanted.keys() == bundle["routes"].keys(), "scope", "联合送审需要包含全部渠道扫描")
    return wanted


def submit(desk, actor, at, body):
    fields(body, ("id", "package", "catalogue_digest", "plans"))
    id_value = identifier(body["id"], "送审编号")
    normalized = package.normalize(body["package"])
    proposed = _scope(desk, actor, normalized, body["plans"])
    feed_hash = digest(body["catalogue_digest"], "公告基线摘要")
    checkout = hash_record({"package": normalized, "plans": proposed, "catalogue": feed_hash})
    prior = desk.row("SELECT * FROM submissions WHERE id=?", id_value)
    if prior:
        need(prior["actor"] == actor.id and prior["request"] == checkout,
             "conflict", "送审编号已经绑定其他内容")
        return {**json.loads(prior["result"]), "replayed": True}
    head = catalog.head(desk)
    need(head is not None and head["digest"] == feed_hash, "conflict", "提交前公告基线已更新")
    need(head["received_at"] <= at, "time", "当前时点早于公告登记时间")
    for channel, plan in sorted(proposed.items()):
        need(policy.read(desk, channel)["revision"] == plan["policy"], "conflict", "提交前发行要求已更新")
        need(not desk.scalar("SELECT 1 FROM scans WHERE id=?", plan["id"]),
             "conflict", "联合送审扫描编号已经使用")
    accepted = package.register(desk, actor, at, body["package"])
    checks = []
    for channel, plan in sorted(proposed.items()):
        scan = detect.scan(desk, actor, at, {
            "id": plan["id"],
            "channel": channel,
            "package": accepted["id"],
            "revision": accepted["revision"],
        })
        checks.append({
            "channel": channel,
            "id": scan["id"],
            "policy": scan["policy"],
            "findings": len(scan["findings"]),
            "blocks": sum(finding["blocking"] for finding in scan["findings"]),
        })
    outcome = {
        "id": id_value,
        "package": accepted["id"],
        "revision": accepted["revision"],
        "package_digest": accepted["digest"],
        "catalogue_digest": feed_hash,
        "scans": checks,
    }
    desk.change("INSERT INTO submissions VALUES (?,?,?,?)", id_value, actor.id, checkout, encode(outcome))
    desk.event(actor, at, "submit-package", id_value, package=accepted["id"], revision=accepted["revision"],
               scans=[scan["id"] for scan in checks])
    return {**outcome, "replayed": False}


def show(desk, actor, _at, body):
    fields(body, ("id",))
    id_value = identifier(body["id"], "送审编号")
    record = desk.find("SELECT * FROM submissions WHERE id=?", (id_value,), "送审记录")
    result = json.loads(record["result"])
    need(record["actor"] == actor.id or actor.role in {"analyst", "auditor", "security"},
         "permissions", "经办无法查看该联合送审")
    if actor.channel is not None:
        scans = [row for row in result["scans"] if row["channel"] == actor.channel]
        need(scans, "scope", "送审记录不包含该渠道")
        result["scans"] = scans
    return result
