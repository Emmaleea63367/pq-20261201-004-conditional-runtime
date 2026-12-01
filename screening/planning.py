"""在登记新版本之前估算不同渠道和本地配置的变化。"""

import json
from collections import defaultdict

from . import catalog, detect, package, policy
from .input import digest, fields, hash_record, identifier, integer, need, sequence


def _plans(bundle, channel):
    if channel not in bundle["routes"]:
        return {}
    return package.plans(bundle["routes"][channel])


def _paths(bundle, channel, settings_value):
    if channel not in bundle["routes"]:
        return {}
    return package.variant_components(bundle, channel, settings_value)


def _files(bundle, channel):
    if channel not in bundle["routes"]:
        return {}
    return {row["name"]: row for row in package.visible_assets(bundle, channel)}


def _component_changes(before, after, channel, old_settings, new_settings):
    old_trails = _paths(before, channel, old_settings)
    new_trails = _paths(after, channel, new_settings)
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
        "activation": row["activation"],
        "conditions": row["conditions"],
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


def _variant_difference(before, after, rule, feed, notices, before_digest, after_digest,
                        name, before_plan, after_plan):
    channel = rule["id"]
    old = (detect.evaluate({"digest": before_digest}, before, channel, rule, feed, notices, name)
           if before_plan is not None else None)
    new = (detect.evaluate({"digest": after_digest}, after, channel, rule, feed, notices, name)
           if after_plan is not None else None)
    before_findings, after_findings = _findings(old), _findings(new)
    removed = [before_findings[key] for key in sorted(before_findings.keys() - after_findings.keys())]
    added = [after_findings[key] for key in sorted(after_findings.keys() - before_findings.keys())]
    old_settings = before_plan["settings"] if before_plan else {}
    new_settings = after_plan["settings"] if after_plan else {}
    return {
        "channel": channel,
        "plan": name,
        "policy": rule["revision"],
        "before_exists": old is not None,
        "after_exists": new is not None,
        "settings_before": old_settings if before_plan else None,
        "settings_after": new_settings if after_plan else None,
        "settings_changed": bool(before_plan and after_plan and old_settings != new_settings),
        "complete_before": bool(before_plan and before_plan["complete"]),
        "complete_after": bool(after_plan and after_plan["complete"]),
        "component_changes": _component_changes(before, after, channel, old_settings, new_settings),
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
    feed = catalog.head(desk)
    need(feed is not None, "missing", "候选检查需要已登记的公告")
    notices = catalog.as_of(desk, feed["sequence"])
    candidate_hash = hash_record(candidate)
    differences = []
    blockers = []
    for channel in channels:
        rule = policy.read(desk, channel)
        old_plans = _plans(before, channel)
        new_plans = _plans(candidate, channel)
        for name in sorted(old_plans.keys() | new_plans.keys()):
            row = _variant_difference(before, candidate, rule, feed, notices, prior["digest"],
                                      candidate_hash, name, old_plans.get(name), new_plans.get(name))
            differences.append(row)
            blockers.extend({**item, "plan": name} for item in row["candidate_blockers"])
    return {
        "package": prior["id"],
        "prior": prior["digest"],
        "candidate": candidate_hash,
        "catalogue": feed["digest"],
        "comparison": differences,
        "candidate_blockers": blockers,
        "new_variants": sorted(row["plan"] for row in differences
                               if row["after_exists"] and not row["before_exists"]),
        "removed_variants": sorted(row["plan"] for row in differences
                                   if row["before_exists"] and not row["after_exists"]),
        "unverified_variants": sorted(row["plan"] for row in differences
                                      if row["after_exists"] and not row["complete_after"]),
        "switched_settings": sorted(row["plan"] for row in differences
                                    if row["settings_changed"] or
                                    (row["before_exists"] and not row["after_exists"])),
    }


def _release_plan_names(content):
    return [item["plan"] for item in content["plans"]], list(content["unknown_plans"])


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
    possible = {item["id"]: item for item in catalog.as_of(desk, feed["sequence"])}
    need(notice_id in possible, "missing", "未登记对应公告")
    notice = possible[notice_id]
    found = []
    for row in desk.rows("""
        SELECT r.id,r.package,r.issued_at,r.body AS release_body FROM releases AS r
        WHERE r.channel=? AND r.package>? AND r.retired_at IS NULL ORDER BY r.package
    """, channel, after):
        content = json.loads(row["release_body"])
        pkg, bundle = package.load(desk, row["package"], content["revision"])
        targets = defaultdict(list)
        for item in bundle["components"].values():
            if item["product"] != notice["product"]:
                continue
            targets[item["product"]].append(item["id"])
        if not targets:
            continue
        released, unknown = _release_plan_names(content)
        findings = []
        excluded = []
        for name in sorted(set(released) | set(unknown)):
            current = detect.evaluate(pkg, bundle, channel, rule, feed, [notice], name)
            for item in current["findings"]:
                if item["category"] != "component-advisory":
                    continue
                findings.append({**item, "plan": name, "unknown": name in unknown})
            excluded.extend({**item, "plan": name, "unknown": name in unknown}
                            for item in current["excluded_components"])
        found.append({
            "release": row["id"],
            "package": row["package"],
            "revision": content["revision"],
            "components": sorted(targets[notice["product"]]),
            "findings": findings,
            "excluded_components": excluded,
            "unknown_plans": unknown,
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
        for name in sorted(_plans(bundle, channel)):
            result = detect.evaluate(record, bundle, channel, rule, feed, notices, name)
            for item in result["findings"]:
                if item["category"] != "component-advisory":
                    continue
                evidence = item["evidence"]
                key = (evidence["product"], evidence["version"], evidence["build"], evidence["advisory"])
                reach = merged.setdefault(key, {"product": key[0], "version": key[1], "build": key[2],
                                                 "advisory": key[3], "uses": []})
                reach["uses"].append({
                    "channel": channel,
                    "plan": name,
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
