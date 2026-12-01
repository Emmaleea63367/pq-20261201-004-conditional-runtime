"""为发行渠道内的每个本地配置变体计算并说明安全发现。"""

import json
from collections import defaultdict

from . import catalog, package, policy
from .input import encode, fields, hash_record, identifier, need


def _finding(kind, subject, evidence, severity, blocking, waivable):
    context = {"category": kind, "subject": subject, "evidence": evidence}
    return {
        "id": hash_record(context),
        **context,
        "severity": severity,
        "blocking": blocking,
        "waivable": waivable,
    }


def _components(bundle, channel, current, rule, notices):
    """在某一配置变体下判定组件公告；只按该配置实际可达的组件得出结论。"""
    reachable = package.variant_components(bundle, channel, current["settings"])
    by_product = defaultdict(list)
    for item in notices:
        by_product[item["product"]].append(item)
    findings = []
    excluded = []
    for id_value, component in bundle["components"].items():
        for notice in by_product[component["product"]]:
            state = catalog.classification(notice, component)
            if state is None:
                continue
            trail = reachable.get(id_value)
            basis = {
                "advisory": notice["id"],
                "notice_revision": notice["revision"],
                "product": component["product"],
                "version": component["version"],
                "build": component["build"],
                "trail": trail,
            }
            if trail is None:
                excluded.append({"component": id_value, **basis, "result": "not-reachable",
                                 "outcome": "clear", "plan": current["name"]})
                continue
            if state in {"role-excluded", "feature-disabled", "confirmed-backport"}:
                excluded.append({"component": id_value, **basis, "result": state,
                                 "outcome": "clear", "plan": current["name"]})
                continue
            detail = {"plan": current["name"]}
            severity = notice["severity"]
            findings.append(_finding(
                "component-advisory", id_value, {**basis, **detail},
                severity, policy.meets_limit(severity, rule),
                severity != "critical" and rule["allow_exceptions"],
            ))
    return findings, excluded


def _exposure(bundle, channel, rule, current):
    findings = []
    for asset in package.visible_assets(bundle, channel):
        if not policy.allows_material(asset, rule):
            findings.append(_finding("audience-exposure", asset["name"], {
                "classification": asset["classification"], "audience": rule["audience"],
                "sha256": asset["sha256"],
            }, "critical", True, False))
        if asset["kind"] == "worksheet" and not rule["allow_workbook"]:
            findings.append(_finding("workbook-exposure", asset["name"], {
                "sha256": asset["sha256"], "kind": asset["kind"],
            }, "high", True, False))
    settings_value = current["settings"]
    if settings_value["remote_fetch"] and not rule["allow_remote"]:
        findings.append(_finding("remote-loading", channel, {
            "enabled": True, "plan": current["name"],
        }, "high", True, False))
    if settings_value["inline_workbook"] and not rule["allow_workbook"]:
        findings.append(_finding("embedded-workbook", channel, {
            "enabled": True, "plan": current["name"],
        }, "high", True, False))
    return findings


def evaluate(row, bundle, channel, rule, feed, notices, plan_name):
    current = package.plan(bundle, channel, plan_name)
    result, exclusions = _components(bundle, channel, current, rule, notices)
    result.extend(_exposure(bundle, channel, rule, current))
    findings = sorted(result, key=lambda finding: (finding["category"], finding["subject"], finding["id"]))
    return {
        "package": bundle["id"], "revision": bundle["revision"], "package_digest": row["digest"],
        "channel": channel, "policy": rule["revision"], "policy_digest": hash_record(rule),
        "catalogue": feed["sequence"], "catalogue_digest": feed["digest"],
        "plan": plan_name, "settings": current["settings"],
        "variant_digest": package.variant_fingerprint(bundle, channel, plan_name),
        "findings": findings, "excluded_components": exclusions,
    }


def verdict(row, bundle, channel, rule, feed, notices, plan_name):
    """一次完整审查的存档形态：除本次配置外，还写明渠道内其余配置的复核状态。"""
    result = evaluate(row, bundle, channel, rule, feed, notices, plan_name)
    result["variants"] = variant_summary(bundle, channel)
    return result


def variant_summary(bundle, channel):
    return [
        {"plan": item["name"], "settings": item["settings"], "complete": item["complete"],
         "reviews": item["reviews"]}
        for item in sorted(package.plans(bundle["routes"][channel]).values(), key=lambda row: row["name"])
    ]


def scan(desk, actor, at, body):
    fields(body, ("id", "package", "revision", "channel", "plan"))
    id_value = identifier(body["id"], "审查编号")
    channel = identifier(body["channel"], "发行渠道")
    plan_name = identifier(body["plan"], "配置组合")
    actor.require_scope(channel)
    pkg, bundle = package.load(desk, body["package"], body["revision"])
    need(channel in bundle["routes"], "scope", "发行包不面向该渠道")
    package.plan(bundle, channel, plan_name)
    existing = desk.row("SELECT * FROM scans WHERE id=?", id_value)
    if existing:
        need((existing["package"], existing["package_revision"], existing["channel"], existing["plan"]) ==
             (pkg["id"], pkg["revision"], channel, plan_name), "conflict", "不能复用审查号绑定其他包")
        return {"id": id_value, "checked_at": existing["checked_at"], "replayed": True,
                **json.loads(existing["result"])}
    rule = policy.read(desk, channel)
    feed = catalog.head(desk)
    need(feed is not None, "missing", "扫描需要公告基线")
    need(feed["received_at"] <= at, "time", "当前时间早于公告收到时点")
    verdict_data = verdict(pkg, bundle, channel, rule, feed, catalog.as_of(desk, feed["sequence"]), plan_name)
    desk.change("INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?)",
                id_value, pkg["id"], pkg["revision"], channel, plan_name, rule["revision"],
                feed["sequence"], encode(verdict_data), at)
    for finding in verdict_data["findings"]:
        desk.change("INSERT INTO finding_rows VALUES (?,?,?)", id_value, finding["id"], encode(finding))
    desk.event(actor, at, "scan-package", id_value, package=pkg["id"], revision=pkg["revision"],
               channel=channel, plan=plan_name, findings=len(verdict_data["findings"]),
               catalogue=feed["sequence"])
    return {"id": id_value, "checked_at": at, "replayed": False, **verdict_data}


def details(desk, actor, raw):
    id_value = identifier(raw, "审查编号")
    result = desk.find("SELECT * FROM scans WHERE id=?", (id_value,), "审查编号")
    actor.require_scope(result["channel"])
    return result


def show(desk, actor, _at, body):
    fields(body, ("id",))
    row = details(desk, actor, body["id"])
    return {"id": row["id"], "checked_at": row["checked_at"], **json.loads(row["result"])}


def finding(desk, scan_row, key):
    from .input import digest
    digest(key, "发现指纹")
    return json.loads(desk.find(
        "SELECT body FROM finding_rows WHERE scan=? AND id=?", (scan_row["id"], key), "安全发现",
    )["body"])
