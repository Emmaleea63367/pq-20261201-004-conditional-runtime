"""为特定发行渠道计算并说明安全发现。"""

import json
from collections import defaultdict

from . import catalog, package, policy
from .input import encode, fields, hash_record, identifier, integer, need


def _finding(kind, subject, evidence, severity, blocking, waivable):
    context = {"category": kind, "subject": subject, "evidence": evidence}
    return {
        "id": hash_record(context),
        **context,
        "severity": severity,
        "blocking": blocking,
        "waivable": waivable,
    }


def components(bundle, channel, rule, notices):
    reachable = package.reachability(bundle, channel)
    by_product = defaultdict(list)
    for item in notices:
        by_product[item["product"]].append(item)
    findings = []
    considered = []
    for id_value, component in bundle["components"].items():
        for notice in by_product[component["product"]]:
            classification = catalog.classification(notice, component)
            if classification is None:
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
            if classification == "affected" and trail is not None:
                severity = notice["severity"]
                findings.append(_finding(
                    "component-advisory", id_value, basis, severity, policy.meets_limit(severity, rule),
                    severity != "critical" and rule["allow_exceptions"],
                ))
            else:
                considered.append({"component": id_value, **basis,
                                   "result": "not-reachable" if trail is None else classification})
    return findings, considered


def exposure(bundle, channel, rule):
    route = bundle["routes"][channel]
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
    if route["remote_fetch"] and not rule["allow_remote"]:
        findings.append(_finding("remote-loading", channel, {"enabled": True}, "high", True, False))
    if route["inline_workbook"] and not rule["allow_workbook"]:
        findings.append(_finding("embedded-workbook", channel, {"enabled": True}, "high", True, False))
    return findings


def evaluate(row, bundle, channel, rule, feed, notices):
    result, exclusions = components(bundle, channel, rule, notices)
    result.extend(exposure(bundle, channel, rule))
    findings = sorted(result, key=lambda finding: (finding["category"], finding["subject"], finding["id"]))
    return {
        "package": bundle["id"], "revision": bundle["revision"], "package_digest": row["digest"],
        "channel": channel, "policy": rule["revision"], "policy_digest": hash_record(rule),
        "catalogue": feed["sequence"], "catalogue_digest": feed["digest"],
        "findings": findings, "excluded_components": exclusions,
    }


def scan(desk, actor, at, body):
    fields(body, ("id", "package", "revision", "channel"))
    id_value = identifier(body["id"], "审查编号")
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    pkg, bundle = package.load(desk, body["package"], body["revision"])
    need(channel in bundle["routes"], "scope", "发行包不面向该渠道")
    existing = desk.row("SELECT * FROM scans WHERE id=?", id_value)
    if existing:
        need((existing["package"], existing["package_revision"], existing["channel"]) ==
             (pkg["id"], pkg["revision"], channel), "conflict", "不能复用审查号绑定其他包")
        return {"id": id_value, "checked_at": existing["checked_at"], "replayed": True,
                **json.loads(existing["result"])}
    rule = policy.read(desk, channel)
    feed = catalog.head(desk)
    need(feed is not None, "missing", "扫描需要公告基线")
    need(feed["received_at"] <= at, "time", "当前时间早于公告收到时点")
    verdict = evaluate(pkg, bundle, channel, rule, feed, catalog.as_of(desk, feed["sequence"]))
    desk.change("INSERT INTO scans VALUES (?,?,?,?,?,?,?,?)",
                id_value, pkg["id"], pkg["revision"], channel, rule["revision"],
                feed["sequence"], encode(verdict), at)
    for finding in verdict["findings"]:
        desk.change("INSERT INTO finding_rows VALUES (?,?,?)", id_value, finding["id"], encode(finding))
    desk.event(actor, at, "scan-package", id_value, package=pkg["id"], revision=pkg["revision"],
               channel=channel, findings=len(verdict["findings"]), catalogue=feed["sequence"])
    return {"id": id_value, "checked_at": at, "replayed": False, **verdict}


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
