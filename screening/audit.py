"""核对审查事实的记录顺序以及存档的内部证据。"""

import json

from . import catalog, detect, package, policy, release
from .input import digest, fields, hash_record, hash_text, identifier, integer, need, sequence


def verify_segment(body):
    fields(body, ("after", "prior", "entries"))
    pos = integer(body["after"], "审计起点")
    prior = digest(body["prior"], "接续摘要")
    if pos == 0:
        need(prior == "0" * 64, "integrity", "审计起点的前序应为空摘要")
    for row in sequence(body["entries"], "审计记录", limit=1000):
        fields(row, ("number", "prior", "digest", "entry"))
        need(integer(row["number"], "审计编号", 1) == pos + 1, "integrity", "审计记录有缺口")
        need(row["prior"] == prior, "integrity", "审计接续摘要不符")
        entry = fields(row["entry"], ("at", "actor", "action", "target", "details"))
        integer(entry["at"], "审计时刻")
        identifier(entry["actor"], "审计经办")
        identifier(entry["action"], "审计动作")
        need(isinstance(entry["target"], str) and isinstance(entry["details"], dict),
             "format", "审计对象和详情格式错误")
        ahead = hash_record({"n": row["number"], "prior": prior, "entry": entry})
        need(digest(row["digest"], "审计记录摘要") == ahead, "integrity", "审计记录内容不符")
        pos, prior = row["number"], row["digest"]
    return {"number": pos, "digest": prior}


def _materialize(rows):
    return [{**row, "entry": json.loads(row["entry"])} for row in rows]


def segment(desk, actor, _at, body):
    fields(body, (), ("after", "limit"))
    need(actor.channel is None, "scope", "完整审计段只提供给全局经办")
    after = integer(body.get("after", 0), "审计游标")
    limit = integer(body.get("limit", 100), "审计段长度", 1, 1000)
    prior = (desk.find("SELECT digest FROM journal WHERE number=?", (after,), "审计接续点")["digest"]
             if after else "0" * 64)
    records = desk.rows("SELECT * FROM journal WHERE number>? ORDER BY number LIMIT ?", after, limit + 1)
    envelope = {"after": after, "prior": prior, "entries": _materialize(records[:limit])}
    mark = verify_segment(envelope)
    return {"segment": envelope, "end": mark, "next": mark["number"] if len(records) > limit else None}


def _check_journal(desk):
    pos, prior = 0, "0" * 64
    while True:
        rows = desk.rows("SELECT * FROM journal WHERE number>? ORDER BY number LIMIT 1000", pos)
        if not rows:
            return {"number": pos, "digest": prior}
        result = verify_segment({"after": pos, "prior": prior, "entries": _materialize(rows)})
        pos, prior = result["number"], result["digest"]


def _scan_valid(desk, row, serialized):
    pkg, bundle = package.load(desk, row["package"], row["package_revision"])
    current = policy.read(desk, row["channel"], row["policy_revision"])
    snapshot = desk.find("SELECT * FROM catalogue WHERE sequence=?", (row["catalog_sequence"],), "扫描公告")
    calculated = detect.verdict(pkg, bundle, row["channel"], current, snapshot,
                                catalog.as_of(desk, snapshot["sequence"]), row["plan"])
    stored = desk.rows("SELECT id,body FROM finding_rows WHERE scan=? ORDER BY id", row["id"])
    material = {item["id"]: json.loads(item["body"]) for item in stored}
    expected = {item["id"]: item for item in calculated["findings"]}
    return serialized == calculated and material == expected


def _channel_summary(rows):
    return sorted({row["channel"] for row in rows})


def reconcile(desk, actor, _at, body):
    fields(body, (), ("channel", "limit", "after"))
    channel = body.get("channel")
    if channel is None:
        need(actor.channel is None, "scope", "全库巡检需要全局权限")
    else:
        identifier(channel, "发行渠道")
        actor.require_scope(channel)
        policy.read(desk, channel)
    limit = integer(body.get("limit", 20), "巡检批次", 1, 100)
    after = identifier(body["after"], "扫描游标") if "after" in body else ""
    rows = desk.rows("SELECT * FROM scans WHERE id>? AND (? IS NULL OR channel=?) ORDER BY id LIMIT ?",
                     after, channel, channel, limit + 1)
    result = {"issues": [], "checks": 0, "journal": None, "storage": None,
              "next": rows[limit - 1]["id"] if len(rows) > limit else None}
    if channel is None and not after:
        result["journal"] = _check_journal(desk)
        result["storage"] = {
            "integrity": desk.scalar("PRAGMA quick_check"),
            "foreign_keys": len(desk.rows("PRAGMA foreign_key_check")),
        }
    for row in rows[:limit]:
        issues = result["issues"]
        stored = json.loads(row["result"])
        if not _scan_valid(desk, row, stored):
            issues.append({"kind": "scan-proof-mismatch", "scan": row["id"]})
        releases = desk.rows("SELECT * FROM releases WHERE scan=? ORDER BY id", row["id"])
        for specimen in releases:
            try:
                content = json.loads(specimen["body"])
                release.verify({"digest": specimen["digest"], "release": content},
                               expected=specimen["digest"], channel=row["channel"])
                linked = [item for item in content["plans"] if item["scan"] == row["id"]]
                need(linked, "integrity", "发布件没有引用对应审查")
                for item in linked:
                    plan_row = detect.details(desk, actor, item["scan"])
                    need(item["scan_digest"] == hash_record(json.loads(plan_row["result"])),
                         "integrity", "发布件对应的审查无法复算")
            except ValueError:
                issues.append({"kind": "release-proof-mismatch", "release": specimen["id"], "scan": row["id"]})
        result["checks"] += 1
    result["channels"] = _channel_summary(rows[:limit])
    result["valid"] = not result["issues"] and (
        result["storage"] is None or result["storage"] == {"integrity": "ok", "foreign_keys": 0}
    )
    return result


def inspect_sources(desk, actor, _at, body):
    """复核扫描前登记的证据，保护受限资料正文。"""
    fields(body, (), ("after", "limit"))
    need(actor.channel is None, "scope", "全局来件核对需要全局权限")
    limit = integer(body.get("limit", 25), "来件页长度", 1, 100)
    after = body.get("after")
    key = ""
    revision = 0
    if after is not None:
        boundary = fields(after, ("package", "revision"))
        key = identifier(boundary["package"], "来件游标")
        revision = integer(boundary["revision"], "来件版次", 1)
    rows = desk.rows("""
        SELECT id,revision,digest,body FROM packages
        WHERE id>? OR (id=? AND revision>?) ORDER BY id,revision LIMIT ?
    """, key, key, revision, limit + 1)
    checked = []
    errors = []
    for row in rows[:limit]:
        bundle = json.loads(row["body"])
        prior = desk.scalar(
            "SELECT digest FROM packages WHERE id=? AND revision=?",
            row["id"], row["revision"] - 1,
        )
        ref = {"package": row["id"], "revision": row["revision"]}
        checked.append(ref)
        if row["revision"] > 1 and prior is None:
            errors.append({**ref, "issue": "predecessor-missing"})
        if bundle["parent"] != prior:
            errors.append({**ref, "issue": "predecessor-mismatch"})
        if bundle["id"] != row["id"] or bundle["revision"] != row["revision"]:
            errors.append({**ref, "issue": "key-mismatch"})
        if row["digest"] != hash_record(bundle):
            errors.append({**ref, "issue": "manifest-mismatch"})
        for item in bundle["assets"].values():
            if item["sha256"] != hash_text(item["content"]):
                errors.append({**ref, "issue": "material-mismatch", "asset": item["name"]})
    anchor = catalog.head(desk)
    return {
        "checked": checked,
        "issues": errors,
        "valid": not errors,
        "next": checked[-1] if len(rows) > limit else None,
        "catalogue": anchor,
    }


def release_basis(desk, actor, _at, body):
    fields(body, ("id", "digest"))
    specimen = release.load(desk, actor, body["id"])
    demanded = digest(body["digest"], "独立发布摘要")
    content = json.loads(specimen["body"])
    transferred = release.verify({"digest": specimen["digest"], "release": content},
                                 expected=demanded, channel=specimen["channel"])
    scan = detect.details(desk, actor, specimen["scan"])
    stored = json.loads(scan["result"])
    need(
        content["package_digest"] == stored["package_digest"]
        and content["policy_digest"] == stored["policy_digest"]
        and content["catalogue_digest"] == stored["catalogue_digest"]
        and any(item["scan"] == scan["id"] and item["scan_digest"] == hash_record(stored)
                for item in content["plans"]),
        "integrity",
        "发布件裁决依据与初始审查不同",
    )
    plan_rows = []
    for item in content["plans"]:
        current = detect.details(desk, actor, item["scan"])
        plan_rows.append({"plan": item["plan"], "scan": current["id"],
                          "scan_digest": item["scan_digest"], "reviewed_findings": item["review"]})
    need(_scan_valid(desk, scan, stored), "integrity", "发布件依据无法按原样复算")
    return {
        "release": specimen["id"],
        "channel": specimen["channel"],
        "issued_at": specimen["issued_at"],
        "retired_at": specimen["retired_at"],
        "scan": scan["id"],
        "plans": plan_rows,
        "unknown_plans": content["unknown_plans"],
        "scope_digest": content["scope_digest"],
        "policy_digest": content["policy_digest"],
        "catalogue_digest": content["catalogue_digest"],
        "transfer": transferred,
    }
