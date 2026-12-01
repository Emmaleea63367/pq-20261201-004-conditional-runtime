"""在登记新版本之前估算不同渠道的变化。"""

import json
from collections import defaultdict

from . import catalog, detect, package, policy
from .input import digest, fields, hash_record, identifier, integer, need, sequence


def _paths(bundle, channel):
    return package.reachability(bundle, channel) if channel in bundle["routes"] else {}


def _files(bundle, channel):
    if channel not in bundle["routes"]:
        return {}
    return {row["name"]: row for row in package.visible_assets(bundle, channel)}


def _component_changes(before, after, channel):
    old_trails = _paths(before, channel)
    new_trails = _paths(after, channel)
    changes = []
    for id_value in sorted(old_trails.keys() | new_trails.keys()):
        old_trail = old_trails.get(id_value)
        new_trail = new_trails.get(id_value)
        old_component = before["components"].get(id_value) if old_trail else None
        new_component = after["components"].get(id_value) if new_trail else None
        if old_component is None:
            change = "newly-reachable"
        elif new_component is None:
            change = "no-longer-reachable"
        elif old_component["product"] != new_component["product"]:
            change = "product-changed"
        elif old_component["version"] != new_component["version"]:
            change = "version-changed"
        elif old_component["build"] != new_component["build"]:
            change = "build-changed"
        elif old_component["features"] != new_component["features"]:
            change = "features-changed"
        elif old_component != new_component or old_trail != new_trail:
            change = "path-changed"
        else:
            continue
        changes.append({
            "component": id_value,
            "change": change,
            "from": _public_component(old_component, old_trail),
            "to": _public_component(new_component, new_trail),
        })
    return changes


def _public_component(row, trail):
    if row is None:
        return None
    return {
        "product": row["product"],
        "version": row["version"],
        "build": row["build"],
        "role": row["role"],
        "features": row["features"],
        "trail": trail,
    }


def _file_changes(before, after, channel):
    left, right = _files(before, channel), _files(after, channel)
    changes = []
    for name in sorted(left.keys() | right.keys()):
        old, new = left.get(name), right.get(name)
        if old == new:
            continue
        changes.append({
            "name": name,
            "change": "newly-visible" if old is None else "unpublished" if new is None else "changed",
            "before": _public_file(old),
            "after": _public_file(new),
        })
    return changes


def _public_file(row):
    if row is None:
        return None
    return {key: row[key] for key in ("kind", "classification", "sha256")}


def _findings(result):
    if result is None:
        return {}
    return {item["id"]: item for item in result["findings"]}


def _channel_difference(before, after, rule, feed, notices, before_digest, after_digest):
    channel = rule["id"]
    old = detect.evaluate({"digest": before_digest}, before, channel, rule, feed, notices) if channel in before["routes"] else None
    new = detect.evaluate({"digest": after_digest}, after, channel, rule, feed, notices) if channel in after["routes"] else None
    before_findings, after_findings = _findings(old), _findings(new)
    removed = [before_findings[key] for key in sorted(before_findings.keys() - after_findings.keys())]
    added = [after_findings[key] for key in sorted(after_findings.keys() - before_findings.keys())]
    return {
        "channel": channel,
        "policy": rule["revision"],
        "before_exists": old is not None,
        "after_exists": new is not None,
        "component_changes": _component_changes(before, after, channel),
        "file_changes": _file_changes(before, after, channel),
        "added_findings": added,
        "removed_findings": removed,
        "candidate_blockers": [item for item in after_findings.values() if item["blocking"]],
    }


def inspect_candidate(desk, actor, _at, body):
    fields(body, ("before", "candidate"))
    base = fields(body["before"], ("package", "revision", "digest"))
    prior, before = package.load(desk, base["package"], base["revision"])
    need(digest(base["digest"], "基线摘要") == prior["digest"], "integrity", "参考发行包摘要不符")
    candidate = package.normalize(body["candidate"])
    need(
        (candidate["id"], candidate["revision"], candidate["parent"], candidate["show"])
        == (prior["id"], prior["revision"] + 1, prior["digest"], before["show"]),
        "conflict",
        "候选必须直接承接参考发行版",
    )
    channels = sorted(before["routes"].keys() | candidate["routes"].keys())
    for channel in channels:
        actor.require_scope(channel)
    rules = [policy.read(desk, channel) for channel in channels]
    feed = catalog.head(desk)
    need(feed is not None, "missing", "候选检查需要已登记的公告")
    notices = catalog.as_of(desk, feed["sequence"])
    candidate_hash = hash_record(candidate)
    differences = [
        _channel_difference(before, candidate, rule, feed, notices, prior["digest"], candidate_hash)
        for rule in rules
    ]
    return {
        "package": prior["id"],
        "prior": prior["digest"],
        "candidate": candidate_hash,
        "catalogue": feed["digest"],
        "comparison": differences,
    }


def advisory_routes(desk, actor, _at, body):
    fields(body, ("advisory", "channel"), ("after", "limit"))
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    notice_id = identifier(body["advisory"], "公告")
    limit = integer(body.get("limit", 25), "页大小", 1, 100)
    after = identifier(body["after"], "发行包游标") if "after" in body else ""
    rule = policy.read(desk, channel)
    feed = catalog.head(desk)
    need(feed is not None, "missing", "尚未登记公告")
    possible = {
        item["id"]: item for item in catalog.as_of(desk, feed["sequence"])
    }
    need(notice_id in possible, "missing", "未登记对应公告")
    notice = possible[notice_id]
    found = []
    for row in desk.rows("""
        SELECT r.id,r.package,r.issued_at,s.package_revision FROM releases AS r JOIN scans AS s ON r.scan=s.id
        WHERE r.channel=? AND r.package>? AND r.retired_at IS NULL ORDER BY r.package
    """, channel, after):
        pkg, bundle = package.load(desk, row["package"], row["package_revision"])
        targets = defaultdict(list)
        for item in bundle["components"].values():
            if item["product"] != notice["product"]:
                continue
            targets[item["product"]].append(item["id"])
        if not targets:
            continue
        current = detect.evaluate(pkg, bundle, channel, rule, feed, [notice])
        found.append({
            "release": row["id"],
            "package": row["package"],
            "revision": row["package_revision"],
            "components": sorted(targets[notice["product"]]),
            "findings": [item for item in current["findings"] if item["category"] == "component-advisory"],
            "excluded_components": current["excluded_components"],
        })
        if len(found) > limit:
            break
    return {
        "advisory": notice_id,
        "notice_revision": notice["revision"],
        "channel": channel,
        "items": found[:limit],
        "next": found[limit - 1]["package"] if len(found) > limit else None,
    }


def affected_builds(desk, actor, _at, body):
    fields(body, ("package", "revision", "channels"))
    record, bundle = package.load(desk, body["package"], body["revision"])
    channels = [identifier(item, "发行渠道") for item in sequence(body["channels"], "渠道", minimum=1, limit=50)]
    need(len(set(channels)) == len(channels), "duplicate", "渠道重复")
    feed = catalog.head(desk)
    need(feed is not None, "missing", "尚未登记公告")
    notices = catalog.as_of(desk, feed["sequence"])
    merged = {}
    for channel in channels:
        actor.require_scope(channel)
        rule = policy.read(desk, channel)
        result = detect.evaluate(record, bundle, channel, rule, feed, notices)
        for item in result["findings"]:
            if item["category"] != "component-advisory":
                continue
            evidence = item["evidence"]
            key = (evidence["product"], evidence["version"], evidence["build"], evidence["advisory"])
            reach = merged.setdefault(key, {"product": key[0], "version": key[1], "build": key[2],
                                             "advisory": key[3], "uses": []})
            reach["uses"].append({
                "channel": channel,
                "component": item["subject"],
                "finding": item["id"],
                "blocking": item["blocking"],
                "path": evidence["trail"],
            })
    return {
        "package": record["id"],
        "revision": record["revision"],
        "catalogue": feed["sequence"],
        "affected_builds": [merged[key] for key in sorted(merged)],
    }
