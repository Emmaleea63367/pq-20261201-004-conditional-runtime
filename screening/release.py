"""裁决发行资格、生成发行件并核对内容。"""

import json

from . import catalog, detect, package, policy, review
from .input import digest, encode, fields, file_name, hash_record, hash_text, identifier, integer, need, sequence, text


def _decision_state(desk, scan, finding, at):
    finding_id = finding["id"]
    if not finding["blocking"]:
        return {"finding": finding_id, "state": "notice", "exception": None}
    if not finding["waivable"]:
        return {"finding": finding_id, "state": "must-fix", "exception": None}
    disposition = desk.row("""
        SELECT d.decision,d.decided_at,m.enabled FROM decisions AS d JOIN members AS m ON m.id=d.actor
        WHERE d.scan=? AND d.finding=?
    """, scan["id"], finding_id)
    if disposition is None or not disposition["enabled"] or disposition["decided_at"] > at:
        return {"finding": finding_id, "state": "awaits-review", "exception": None}
    if disposition["decision"] != "reviewed-risk":
        return {"finding": finding_id, "state": "must-fix", "exception": None}
    exception = review.effective_exception(desk, scan, finding_id, at)
    return {"finding": finding_id, "state": "excepted" if exception else "awaits-exception",
            "exception": exception}


def assess(desk, scan, at):
    result = json.loads(scan["result"])
    rule = policy.read(desk, scan["channel"])
    feed = catalog.head(desk)
    reasons = []
    if rule["revision"] != scan["policy_revision"]:
        reasons.append("policy-updated")
    if feed is None or feed["sequence"] != scan["catalog_sequence"]:
        reasons.append("catalogue-updated")
    if feed is None or not 0 <= at - feed["received_at"] < rule["catalog_max_age"]:
        reasons.append("catalogue-out-of-date")
    if not 0 <= at - scan["checked_at"] < rule["scan_max_age"]:
        reasons.append("scan-out-of-date")
    decisions = [_decision_state(desk, scan, item, at) for item in result["findings"]]
    active = [item["finding"] for item in decisions if item["state"] not in {"notice", "excepted"}]
    return {"scan": scan["id"], "package": scan["package"], "channel": scan["channel"],
            "eligible": not reasons and not active, "stale_reasons": reasons,
            "blocking": active, "decisions": decisions}


def status(desk, actor, at, body):
    fields(body, ("scan",))
    return assess(desk, detect.details(desk, actor, body["scan"]), at)


def _emission(desk, scan, assessment, at):
    pkg, bundle = package.load(desk, scan["package"], scan["package_revision"])
    source = json.loads(scan["result"])
    output = [
        {"name": asset["name"], "kind": asset["kind"], "sha256": asset["sha256"], "content": asset["content"]}
        for asset in package.visible_assets(bundle, scan["channel"])
    ]
    return {
        "version": 1,
        "desk": desk.name,
        "package": pkg["id"],
        "revision": pkg["revision"],
        "package_digest": pkg["digest"],
        "channel": scan["channel"],
        "policy_digest": source["policy_digest"],
        "catalogue_digest": source["catalogue_digest"],
        "scan_digest": hash_record(source),
        "built_at": at,
        "files": output,
        "review": [
            {"finding": row["finding"], "exception": row["exception"]["id"],
             "expires": row["exception"]["expires"]}
            for row in assessment["decisions"] if row["exception"]
        ],
    }


def issue(desk, actor, at, body):
    fields(body, ("id", "scan", "previous"))
    id_value = identifier(body["id"], "发布件")
    scan = detect.details(desk, actor, body["scan"])
    pkg, _ = package.load(desk, scan["package"], scan["package_revision"])
    owner = desk.find("SELECT organization FROM members WHERE id=?", (pkg["owner"],), "发行包维护人")
    actor.require_independent(owner["organization"])
    if body["previous"] is not None:
        digest(body["previous"], "上一个发布件摘要")
    assessment = assess(desk, scan, at)
    need(assessment["eligible"], "blocked", "当前规则下有未收口发现或审查依据失效")
    existing = desk.row("SELECT * FROM releases WHERE id=?", id_value)
    if existing:
        need(existing["scan"] == scan["id"] and existing["issued_by"] == actor.id
             and existing["retired_at"] is None, "conflict", "发布编号已用于其他或已停用的发布件")
        return {"id": id_value, "digest": existing["digest"], "replayed": True}
    old = desk.row("SELECT * FROM releases WHERE channel=? AND package=? AND retired_at IS NULL",
                   scan["channel"], scan["package"])
    need(body["previous"] == (old["digest"] if old else None), "conflict", "发布基线已被另一经办推进")
    previous_release = desk.row(
        "SELECT MAX(r.issued_at) AS latest_time,MAX(s.package_revision) AS highest_revision"
        " FROM releases r JOIN scans s ON r.scan=s.id WHERE r.channel=? AND r.package=?",
        scan["channel"], scan["package"],
    )
    if previous_release["highest_revision"] is not None:
        need(scan["package_revision"] >= previous_release["highest_revision"] and previous_release["latest_time"] <= at,
             "conflict", "不能倒退发布包版次或时点")
    if old:
        desk.change("UPDATE releases SET retired_at=?,retired_reason=? WHERE id=?", at, "superseded", old["id"])
    data = _emission(desk, scan, assessment, at)
    checksum = hash_record(data)
    need(not desk.scalar("SELECT 1 FROM releases WHERE digest=?", checksum),
         "conflict", "相同发布内容已经登记")
    desk.change("INSERT INTO releases VALUES (?,?,?,?,?,?,?,?,NULL,NULL)", id_value, scan["id"],
                scan["package"], scan["channel"], encode(data), checksum, actor.id, at)
    desk.event(actor, at, "issue-release", id_value, scan=scan["id"], channel=scan["channel"],
               digest=checksum, previous=body["previous"])
    return {"id": id_value, "digest": checksum, "replayed": False}


def load(desk, actor, raw):
    id_value = identifier(raw, "发布件")
    row = desk.find("SELECT * FROM releases WHERE id=?", (id_value,), "发布件")
    actor.require_scope(row["channel"])
    return row


def revoke(desk, actor, at, body):
    fields(body, ("id", "reason"))
    row = load(desk, actor, body["id"])
    why = text(body["reason"], "停发依据")
    need(row["issued_at"] <= at, "time", "停发早于发件")
    if row["retired_at"] is not None:
        need(row["retired_reason"] == why, "conflict", "发布件已按不同原因停发")
        return {"id": row["id"], "retired_at": row["retired_at"], "replayed": True}
    desk.change("UPDATE releases SET retired_at=?,retired_reason=? WHERE id=?", at, why, row["id"])
    desk.event(actor, at, "revoke-release", row["id"], channel=row["channel"])
    return {"id": row["id"], "retired_at": at, "replayed": False}


def check(desk, actor, at, body):
    fields(body, ("id",))
    row = load(desk, actor, body["id"])
    scan = detect.details(desk, actor, row["scan"])
    current = assess(desk, scan, at)
    historical = json.loads(row["body"])
    active_exceptions = {
        item["exception"]["id"] for item in current["decisions"] if item["exception"] is not None
    }
    exception_changed = any(item["exception"] not in active_exceptions for item in historical["review"])
    return {"id": row["id"], "digest": row["digest"], "package": row["package"], "channel": row["channel"],
            "issued_at": row["issued_at"], "retired_at": row["retired_at"], "retired_reason": row["retired_reason"],
            "exception_changed": exception_changed, "assessment": current,
            "active": row["retired_at"] is None and current["eligible"] and not exception_changed}


def export(desk, actor, at, body):
    fields(body, ("id",))
    state = check(desk, actor, at, body)
    need(state["active"], "blocked", "发布件当前不可交付")
    row = load(desk, actor, body["id"])
    envelope = {"digest": row["digest"], "release": json.loads(row["body"])}
    verify(envelope, expected=row["digest"], channel=row["channel"])
    return envelope


def verify(body, *, expected, channel=None):
    fields(body, ("digest", "release"))
    wanted = digest(expected, "独立获得的发布件摘要")
    data = fields(body["release"], ("version", "desk", "package", "revision", "package_digest", "channel",
                                  "policy_digest", "catalogue_digest", "scan_digest", "built_at", "files", "review"))
    need(type(data["version"]) is int and data["version"] == 1, "format", "发布件版本不受支持")
    for key in ("desk", "package", "channel"):
        identifier(data[key], key)
    for key in ("package_digest", "policy_digest", "catalogue_digest", "scan_digest"):
        digest(data[key], key)
    if channel is not None:
        need(identifier(channel, "预期渠道") == data["channel"], "scope", "发布件渠道不符")
    integer(data["revision"], "发行包版次", 1)
    integer(data["built_at"], "发布件生成时间")
    names = set()
    for asset in sequence(data["files"], "发布对象", limit=800, minimum=1):
        fields(asset, ("name", "kind", "sha256", "content"))
        name = file_name(asset["name"])
        need(name not in names, "duplicate", "发布件对象名重复")
        names.add(name)
        need(asset["kind"] in package.MATERIALS, "format", "发布件包含未知素材类别")
        checksum = hash_text(text(asset["content"], "发布素材", 16_000))
        need(checksum == digest(asset["sha256"], "对象摘要"), "integrity", "素材内容与对象摘要不符")
    flagged = set()
    for item in sequence(data["review"], "例外索引", limit=20_000):
        fields(item, ("finding", "exception", "expires"))
        finding = digest(item["finding"], "发现摘要")
        identifier(item["exception"], "例外编号")
        integer(item["expires"], "例外截止", data["built_at"] + 1)
        need(finding not in flagged, "duplicate", "发现例外重复")
        flagged.add(finding)
    need(wanted == digest(body["digest"], "发布摘要") == hash_record(data),
         "integrity", "发布件摘要与外部记录不一致")
    return {"digest": wanted, "files": sorted(names), "channel": data["channel"], "revision": data["revision"]}
