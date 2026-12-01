"""裁决发行资格、生成带配置范围的发行件并核对内容。"""

import json

from . import catalog, detect, package, policy, review
from .input import (
    digest,
    encode,
    fields,
    file_name,
    hash_record,
    hash_text,
    identifier,
    integer,
    need,
    sequence,
    settings,
    text,
)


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


def _plan_rule(desk, scan, bundle):
    rule = policy.read(desk, scan["channel"])
    available = package.plans(bundle["routes"][scan["channel"]])
    name = json.loads(scan["result"]).get("plan")
    current = available.get(name)
    reasons = []
    if rule["revision"] != scan["policy_revision"]:
        reasons.append("policy-updated")
    if current is None:
        reasons.append("plan-missing")
    else:
        if not current["complete"]:
            reasons.append("plan-unverified")
        for key, value in current["settings"].items():
            if key in rule["settings"] and rule["settings"][key] != value:
                reasons.append("plan-not-permitted")
                break
    return rule, current, reasons


def assess(desk, scan, at):
    result = json.loads(scan["result"])
    _, bundle = package.load(desk, scan["package"], scan["package_revision"])
    rule, current, reasons = _plan_rule(desk, scan, bundle)
    feed = catalog.head(desk)
    if feed is None or feed["sequence"] != scan["catalog_sequence"]:
        reasons.append("catalogue-updated")
    if feed is None or not 0 <= at - feed["received_at"] < rule["catalog_max_age"]:
        reasons.append("catalogue-out-of-date")
    if not 0 <= at - scan["checked_at"] < rule["scan_max_age"]:
        reasons.append("scan-out-of-date")
    decisions = [_decision_state(desk, scan, item, at) for item in result["findings"]]
    active = [item["finding"] for item in decisions if item["state"] not in {"notice", "excepted"}]
    return {"scan": scan["id"], "package": scan["package"], "channel": scan["channel"],
            "plan": result.get("plan"),
            "settings": current["settings"] if current else None,
            "plan_complete": bool(current and current["complete"]),
            "eligible": not reasons and not active, "stale_reasons": reasons,
            "blocking": active, "decisions": decisions}


def status(desk, actor, at, body):
    fields(body, ("scan",))
    return assess(desk, detect.details(desk, actor, body["scan"]), at)


def resolve(desk, actor, bundle, channel, plans):
    """按渠道与配置组合找到已登记的审查，并确保它们共用一份发行依据。"""
    wanted = []
    seen = set()
    for raw in sequence(plans, "放行配置", minimum=1, limit=64):
        name = identifier(raw, "配置组合")
        need(name not in seen, "duplicate", "放行配置重复")
        package.plan(bundle, channel, name)
        row = desk.row(
            "SELECT * FROM scans WHERE package=? AND package_revision=? AND channel=? AND plan=?",
            bundle["id"], bundle["revision"], channel, name,
        )
        need(row is not None, "missing", f"配置组合 {name} 尚未登记实际扫描")
        seen.add(name)
        wanted.append(row)
    wanted.sort(key=lambda row: row["plan"])
    first = wanted[0]
    for row in wanted[1:]:
        need((row["policy_revision"], row["catalog_sequence"]) ==
             (first["policy_revision"], first["catalog_sequence"]),
             "conflict", "放行配置的扫描依据不一致，需按同一策略与公告重新扫描")
    return wanted


def _capture(scan, assessment):
    source = json.loads(scan["result"])
    return {
        "plan": scan["plan"],
        "settings": assessment["settings"],
        "scope_digest": hash_record({"channel": scan["channel"], "plan": scan["plan"],
                                     "settings": assessment["settings"]}),
        "scan": scan["id"],
        "scan_digest": hash_record(source),
        "review": [
            {"finding": row["finding"], "exception": row["exception"]["id"],
             "expires": row["exception"]["expires"]}
            for row in assessment["decisions"] if row["exception"]
        ],
    }


def scope_record(channel, captures, unknown):
    return {"channel": channel,
            "plans": [{"plan": item["plan"], "settings": item["settings"]} for item in captures],
            "unknown": sorted(unknown)}


def issue(desk, actor, at, body):
    fields(body, ("id", "package", "revision", "channel", "plans", "previous"))
    id_value = identifier(body["id"], "发布件")
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    pkg, bundle = package.load(desk, body["package"], body["revision"])
    need(channel in bundle["routes"], "scope", "发行包不面向该渠道")
    owner = desk.find("SELECT organization FROM members WHERE id=?", (pkg["owner"],), "发行包维护人")
    actor.require_independent(owner["organization"])
    if body["previous"] is not None:
        digest(body["previous"], "上一个发布件摘要")
    scans = resolve(desk, actor, bundle, channel, body["plans"])
    assessments = [assess(desk, row, at) for row in scans]
    for current in assessments:
        need(current["eligible"], "blocked", "当前规则下有未收口发现、配置证据不足或审查依据失效")
    captures = [_capture(row, current) for row, current in zip(scans, assessments)]
    allowed = package.plans(bundle["routes"][channel])
    unknown = sorted(set(allowed).difference(item["plan"] for item in captures))
    source = json.loads(scans[0]["result"])
    output = [
        {"name": asset["name"], "kind": asset["kind"], "sha256": asset["sha256"], "content": asset["content"]}
        for asset in package.visible_assets(bundle, channel)
    ]
    record = {
        "version": 2,
        "desk": desk.name,
        "package": pkg["id"],
        "revision": pkg["revision"],
        "package_digest": pkg["digest"],
        "channel": channel,
        "policy_digest": source["policy_digest"],
        "catalogue_digest": source["catalogue_digest"],
        "plans": captures,
        "unknown_plans": unknown,
        "scope_digest": hash_record(scope_record(channel, captures, unknown)),
        "built_at": at,
        "files": output,
    }
    existing = desk.row("SELECT * FROM releases WHERE id=?", id_value)
    if existing:
        stored = json.loads(existing["body"])
        need((existing["channel"], existing["package"], existing["issued_by"],
              existing["retired_at"], stored["revision"],
              [item["plan"] for item in stored["plans"]], stored["unknown_plans"])
             == (channel, pkg["id"], actor.id, None, pkg["revision"],
                 [item["plan"] for item in captures], unknown),
             "conflict", "发布编号已用于其他内容或已停用的发布件")
        return {"id": id_value, "digest": existing["digest"], "replayed": True,
                "plans": [item["plan"] for item in captures], "unknown_plans": unknown}
    old = desk.row("SELECT * FROM releases WHERE channel=? AND package=? AND retired_at IS NULL",
                   channel, pkg["id"])
    need(body["previous"] == (old["digest"] if old else None), "conflict", "发布基线已被另一经办推进")
    previous_release = desk.row(
        "SELECT MAX(r.issued_at) AS latest_time,MAX(s.package_revision) AS highest_revision"
        " FROM releases r JOIN scans s ON r.scan=s.id WHERE r.channel=? AND r.package=?",
        channel, pkg["id"],
    )
    if previous_release["highest_revision"] is not None:
        need(pkg["revision"] >= previous_release["highest_revision"] and previous_release["latest_time"] <= at,
             "conflict", "不能倒退发布包版次或时点")
    if old:
        desk.change("UPDATE releases SET retired_at=?,retired_reason=? WHERE id=?", at, "superseded", old["id"])
    checksum = hash_record(record)
    need(not desk.scalar("SELECT 1 FROM releases WHERE digest=?", checksum),
         "conflict", "相同发布内容已经登记")
    desk.change("INSERT INTO releases VALUES (?,?,?,?,?,?,?,?,NULL,NULL)", id_value, scans[0]["id"],
                pkg["id"], channel, encode(record), checksum, actor.id, at)
    desk.event(actor, at, "issue-release", id_value, scan=scans[0]["id"], channel=channel,
               digest=checksum, plans=[item["plan"] for item in captures], unknown=unknown,
               previous=body["previous"])
    return {"id": id_value, "digest": checksum, "replayed": False,
            "plans": [item["plan"] for item in captures], "unknown_plans": unknown}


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


def _plan_scan(desk, row, item):
    return desk.find("SELECT * FROM scans WHERE id=?", (item["scan"],), "发布件配置的审查")


def current_state(desk, row, at):
    """按当前策略与公告复核发行件声明的每个配置，未知配置不得算作放行。"""
    content = json.loads(row["body"])
    _, bundle = package.load(desk, row["package"], content["revision"])
    plans = []
    for item in content["plans"]:
        scan = _plan_scan(desk, row, item)
        current = assess(desk, scan, at)
        plans.append({"plan": item["plan"], "settings": item["settings"],
                      "scan": scan["id"], "assessment": current})
    active_exceptions = {
        item["exception"]["id"] for entry in plans for item in entry["assessment"]["decisions"]
        if item["exception"] is not None
    }
    historical = [item["exception"] for entry in content["plans"] for item in entry["review"]]
    exception_changed = any(code not in active_exceptions for code in historical)
    unknown = []
    for name in content["unknown_plans"]:
        current = package.plan(bundle, row["channel"], name)
        unknown.append({"plan": name, "settings": current["settings"], "state": "unknown"})
    eligible = all(entry["assessment"]["eligible"] for entry in plans) and not exception_changed
    return {"plans": plans, "unknown_plans": unknown, "exception_changed": exception_changed,
            "eligible": eligible}


def check(desk, actor, at, body):
    fields(body, ("id",))
    row = load(desk, actor, body["id"])
    current = current_state(desk, row, at)
    content = json.loads(row["body"])
    return {"id": row["id"], "digest": row["digest"], "package": row["package"], "channel": row["channel"],
            "revision": content["revision"], "issued_at": row["issued_at"],
            "retired_at": row["retired_at"], "retired_reason": row["retired_reason"],
            "plans": [entry["plan"] for entry in current["plans"]],
            "unknown_plans": [entry["plan"] for entry in current["unknown_plans"]],
            "exception_changed": current["exception_changed"],
            "assessment": {"plans": current["plans"], "eligible": current["eligible"]},
            "active": row["retired_at"] is None and current["eligible"]}


def export(desk, actor, at, body):
    fields(body, ("id",))
    state = check(desk, actor, at, body)
    need(state["active"], "blocked", "发布件当前不可交付")
    row = load(desk, actor, body["id"])
    envelope = {"digest": row["digest"], "release": json.loads(row["body"])}
    verify(envelope, expected=row["digest"], channel=row["channel"])
    return envelope


def verify(body, *, expected, channel=None, plans=None):
    fields(body, ("digest", "release"))
    wanted = digest(expected, "独立获得的发布件摘要")
    data = fields(body["release"], ("version", "desk", "package", "revision", "package_digest", "channel",
                                  "policy_digest", "catalogue_digest", "plans", "unknown_plans",
                                  "scope_digest", "built_at", "files"))
    need(type(data["version"]) is int and data["version"] == 2, "format", "发布件版本不受支持")
    for key in ("desk", "package", "channel"):
        identifier(data[key], key)
    for key in ("package_digest", "policy_digest", "catalogue_digest", "scope_digest"):
        digest(data[key], key)
    if channel is not None:
        need(identifier(channel, "预期渠道") == data["channel"], "scope", "发布件渠道不符")
    integer(data["revision"], "发行包版次", 1)
    integer(data["built_at"], "发布件生成时间")
    unknown = []
    declared = []
    captures = []
    for item in sequence(data["plans"], "放行配置", limit=64, minimum=1):
        fields(item, ("plan", "settings", "scope_digest", "scan", "scan_digest", "review"))
        name = identifier(item["plan"], "配置组合")
        need(name not in declared, "duplicate", "发布件配置重复")
        declared.append(name)
        current = settings(item["settings"], "发布件配置", package.SETTING_VALUES)
        digest(item["scope_digest"], "配置范围摘要")
        need(item["scope_digest"] == hash_record({"channel": data["channel"], "plan": name,
                                                  "settings": current}),
             "integrity", "发布件配置范围与摘要不符")
        identifier(item["scan"], "配置审查编号")
        digest(item["scan_digest"], "配置审查摘要")
        flagged = set()
        for entry in sequence(item["review"], "例外索引", limit=20_000):
            fields(entry, ("finding", "exception", "expires"))
            fingerprint = digest(entry["finding"], "发现摘要")
            identifier(entry["exception"], "例外编号")
            integer(entry["expires"], "例外截止", data["built_at"] + 1)
            need(fingerprint not in flagged, "duplicate", "发现例外重复")
            flagged.add(fingerprint)
        captures.append(item)
    for name in sequence(data["unknown_plans"], "未放行配置", limit=64):
        name = identifier(name, "未放行配置组合")
        need(name not in declared and name not in unknown, "duplicate", "未放行配置重复或与已放行配置重叠")
        unknown.append(name)
    need(data["scope_digest"] == hash_record(scope_record(data["channel"], captures, unknown)),
         "integrity", "发布件的整体配置范围无法复算")
    if plans is not None:
        asked = sorted(identifier(item, "预期放行配置") for item in
                       sequence(plans, "预期放行配置", minimum=1, limit=64))
        need(len(asked) == len(set(asked)), "duplicate", "预期放行配置重复")
        need(asked == sorted(declared), "scope", "发布件实际放行的配置范围与预期不符")
    names = set()
    for asset in sequence(data["files"], "发布对象", limit=800, minimum=1):
        fields(asset, ("name", "kind", "sha256", "content"))
        name = file_name(asset["name"])
        need(name not in names, "duplicate", "发布件对象名重复")
        names.add(name)
        need(asset["kind"] in package.MATERIALS, "format", "发布件包含未知素材类别")
        checksum = hash_text(text(asset["content"], "发布素材", 16_000))
        need(checksum == digest(asset["sha256"], "对象摘要"), "integrity", "素材内容与对象摘要不符")
    need(wanted == digest(body["digest"], "发布摘要") == hash_record(data),
         "integrity", "发布件摘要与外部记录不一致")
    return {"digest": wanted, "files": sorted(names), "channel": data["channel"],
            "revision": data["revision"], "plans": declared, "unknown_plans": unknown}
