"""核查不同扫描的证据并辨别风险消失的原因。"""

import json
from collections import defaultdict

from . import catalog, detect, package, policy
from .input import digest, fields, hash_record, hash_text, identifier, integer, need, unique_ids


def _stable_key(finding):
    evidence = finding["evidence"]
    return finding["category"], finding["subject"], evidence.get("advisory", "")


def _exclusion_index(result):
    return {
        (row["component"], row["advisory"]): row for row in result["excluded_components"]
    }


def _removed_reason(finding, previous, later, later_bundle, exclusions):
    evidence = finding["evidence"]
    if finding["category"] == "component-advisory":
        subject = finding["subject"]
        row = exclusions.get((subject, evidence["advisory"]))
        if row:
            return row["result"]
        if subject not in later_bundle["components"]:
            return "component-removed"
        if later["catalogue"] != previous["catalogue"]:
            return "advisory-or-component-changed"
        return "component-outside-affected-range"
    if finding["category"] in {"audience-exposure", "workbook-exposure"}:
        if finding["subject"] not in later_bundle["routes"][later["channel"]]["assets"]:
            return "asset-unpublished"
        return "audience-or-asset-changed"
    return "route-or-policy-changed"


def compare(desk, actor, _at, body):
    fields(body, ("prior", "next"))
    earlier = detect.details(desk, actor, body["prior"])
    later = detect.details(desk, actor, body["next"])
    need(earlier["package"] == later["package"] and earlier["channel"] == later["channel"],
         "scope", "只能对比同一节目发行包和同渠道审查")
    need(earlier["checked_at"] <= later["checked_at"]
         and earlier["package_revision"] <= later["package_revision"]
         and earlier["catalog_sequence"] <= later["catalog_sequence"]
         and earlier["policy_revision"] <= later["policy_revision"],
         "conflict", "后续审查不能倒退历史依据")
    a, b = json.loads(earlier["result"]), json.loads(later["result"])
    _, bundle = package.load(desk, later["package"], later["package_revision"])
    index_a = {_stable_key(item): item for item in a["findings"]}
    index_b = {_stable_key(item): item for item in b["findings"]}
    changes = []
    exclusions = _exclusion_index(b)
    for identity in sorted(index_a.keys() | index_b.keys()):
        former, current = index_a.get(identity), index_b.get(identity)
        if former is None:
            marker = "new"
        elif current is None:
            marker = _removed_reason(former, a, b, bundle, exclusions)
        elif former["id"] == current["id"]:
            marker = "unchanged" if former == current else "policy-effect-changed"
        else:
            marker = "evidence-changed"
        changes.append({
            "category": identity[0], "subject": identity[1], "advisory": identity[2] or None,
            "before": former["id"] if former else None,
            "after": current["id"] if current else None,
            "reason": marker,
        })
    return {"prior": earlier["id"], "next": later["id"], "changes": changes,
            "same_catalogue": a["catalogue_digest"] == b["catalogue_digest"],
            "same_policy": a["policy_digest"] == b["policy_digest"]}


def trace(desk, actor, _at, body):
    fields(body, ("scan", "finding"))
    scan = detect.details(desk, actor, body["scan"])
    fingerprint = digest(body["finding"], "发现摘要")
    finding = detect.finding(desk, scan, fingerprint)
    result = json.loads(scan["result"])
    record, bundle = package.load(desk, scan["package"], scan["package_revision"])
    rule = policy.read(desk, scan["channel"], scan["policy_revision"])
    feed = desk.find("SELECT * FROM catalogue WHERE sequence=?", (scan["catalog_sequence"],), "公告批次")
    need(
        record["digest"] == hash_record(bundle) == result["package_digest"]
        and hash_record(rule) == result["policy_digest"]
        and feed["digest"] == hash_record(json.loads(feed["body"])) == result["catalogue_digest"],
        "integrity",
        "扫描所用的独立证据无法复算",
    )
    public_record = {
        "scan": scan["id"], "channel": scan["channel"], "finding": finding,
        "package_digest": record["digest"], "policy_digest": result["policy_digest"],
        "catalogue_digest": feed["digest"],
    }
    if finding["category"] == "component-advisory":
        evidence = finding["evidence"]
        notice = desk.find(
            "SELECT body FROM advisories WHERE id=? AND revision=?",
            (evidence["advisory"], evidence["notice_revision"]), "公告版次",
        )
        route = package.reachability(bundle, scan["channel"]).get(finding["subject"])
        need(route == evidence["trail"], "integrity", "扫描所指组件依赖路径无法复算")
        current = bundle["components"][finding["subject"]]
        definition = json.loads(notice["body"])
        need(catalog.classification(definition, current) == "affected", "integrity", "组件命中条件无法复算")
        public_record["basis"] = {"notice": definition, "component": current, "trail": route}
    elif finding["category"] in {"audience-exposure", "workbook-exposure"}:
        asset = bundle["assets"][finding["subject"]]
        need(asset["sha256"] == finding["evidence"]["sha256"] == hash_text(asset["content"]),
             "integrity", "扫描所指素材摘要不符")
        public_record["basis"] = {"kind": asset["kind"], "classification": asset["classification"]}
    else:
        relevant = "remote_fetch" if finding["category"] == "remote-loading" else "inline_workbook"
        public_record["basis"] = {"setting": relevant, "enabled": bundle["routes"][scan["channel"]][relevant]}
    return public_record


def catalogue_impact(desk, actor, at, body):
    fields(body, ("channel",), ("ids", "limit", "after"))
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    rule = policy.read(desk, channel)
    from .release import assess
    limit = integer(body.get("limit", 30), "批量检查上限", 1, 100)
    after = identifier(body["after"], "发布包游标") if "after" in body else ""
    requested = set(unique_ids(body["ids"], "候选发行包", limit=100)) if "ids" in body else None
    where_clause = "r.channel=? AND r.retired_at IS NULL AND r.package>?"
    arguments = (channel, after)
    if requested is not None:
        if not requested:
            return {"items": [], "next": None}
        where_clause += f" AND r.package IN ({','.join('?' for _ in requested)})"
        arguments += tuple(sorted(requested))
    rows = desk.rows(
        f"SELECT r.* FROM releases AS r WHERE {where_clause} ORDER BY r.package LIMIT ?",
        *arguments, limit + 1,
    )
    feed = catalog.head(desk)
    need(feed is not None, "missing", "尚无可用公告基线")
    notices = catalog.as_of(desk, feed["sequence"])
    records = []
    for row in rows[:limit]:
        scan = detect.details(desk, actor, row["scan"])
        pkg, bundle = package.load(desk, scan["package"], scan["package_revision"])
        latest = detect.evaluate(pkg, bundle, channel, rule, feed, notices)
        former = {item["id"] for item in json.loads(scan["result"])["findings"] if item["blocking"]}
        current = {item["id"] for item in latest["findings"] if item["blocking"]}
        gate = assess(desk, scan, at)
        records.append({
            "package": row["package"], "release": row["id"], "revision": pkg["revision"],
            "current_scan_evidence": gate["eligible"],
            "recheck_reasons": gate["stale_reasons"],
            "newly_blocking": sorted(current - former),
            "no_longer_blocking": sorted(former - current),
            "still_blocking": sorted(former & current),
        })
    return {"items": records, "next": rows[limit - 1]["package"] if len(rows) > limit else None}


def package_surface(desk, actor, _at, body):
    fields(body, ("package", "revision", "channel"))
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    pkg, bundle = package.load(desk, body["package"], body["revision"])
    reachable = package.reachability(bundle, channel)
    assets = package.visible_assets(bundle, channel)
    groups = defaultdict(list)
    for key, trail in sorted(reachable.items()):
        component = bundle["components"][key]
        groups[component["product"]].append({
            "id": key, "role": component["role"], "version": component["version"], "trail": trail,
        })
    return {"digest": pkg["digest"], "channel": channel, "components_by_product": dict(groups),
            "files": [{"name": a["name"], "kind": a["kind"], "classification": a["classification"]} for a in assets]}
