"""在一个事务中接收发行材料并检查相关渠道的配置变体。"""

import json

from . import catalog, detect, package, policy
from .input import digest, encode, fields, hash_record, identifier, integer, need, sequence


def _scope(desk, actor, bundle, plans):
    wanted = []
    used_scans = set()
    used_variants = set()
    for item in sequence(plans, "关联扫描", minimum=1, limit=200):
        fields(item, ("id", "channel", "plan", "policy"))
        channel = identifier(item["channel"], "扫描渠道")
        scan_id = identifier(item["id"], "扫描编号")
        plan_name = identifier(item["plan"], "配置组合")
        revision = integer(item["policy"], "策略版次", 1)
        need(channel in bundle["routes"], "scope", "扫描渠道未在发行包声明")
        package.plan(bundle, channel, plan_name)
        need(scan_id not in used_scans, "duplicate", "扫描编号重复")
        need((channel, plan_name) not in used_variants, "duplicate", "同一渠道的配置组合重复送审")
        actor.require_scope(channel)
        wanted.append({"id": scan_id, "channel": channel, "plan": plan_name, "policy": revision})
        used_scans.add(scan_id)
        used_variants.add((channel, plan_name))
    covered = {item["channel"] for item in wanted}
    need(covered == bundle["routes"].keys(), "scope", "联合送审需要覆盖全部渠道")
    return sorted(wanted, key=lambda row: (row["channel"], row["plan"]))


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
    for row in proposed:
        need(policy.read(desk, row["channel"])["revision"] == row["policy"], "conflict", "提交前发行要求已更新")
        need(not desk.scalar("SELECT 1 FROM scans WHERE id=?", row["id"]),
             "conflict", "联合送审扫描编号已经使用")
    accepted = package.register(desk, actor, at, body["package"])
    checks = []
    for row in proposed:
        scan = detect.scan(desk, actor, at, {
            "id": row["id"],
            "channel": row["channel"],
            "plan": row["plan"],
            "package": accepted["id"],
            "revision": accepted["revision"],
        })
        checks.append({
            "channel": scan["channel"],
            "plan": scan["plan"],
            "id": scan["id"],
            "policy": scan["policy"],
            "findings": len(scan["findings"]),
            "blocks": sum(finding["blocking"] for finding in scan["findings"]),
            "unknown": [item["plan"] for item in scan["variants"] if not item["complete"]],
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
