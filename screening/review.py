"""对明确的发现作独立处置及限时例外。"""

import json

from . import detect, package, policy
from .input import choose, digest, encode, fields, identifier, integer, need, text


def _package_owner(desk, scan):
    record, _ = package.load(desk, scan["package"], scan["package_revision"])
    return desk.find("SELECT * FROM members WHERE id=?", (record["owner"],), "素材维护人")


def _decision(desk, scan, finding):
    return desk.row("SELECT * FROM decisions WHERE scan=? AND finding=?", scan["id"], finding)


def review_finding(desk, actor, at, body):
    fields(body, ("scan", "finding", "decision", "rationale"))
    scan = detect.details(desk, actor, body["scan"])
    finding = detect.finding(desk, scan, body["finding"])
    actor.require_independent(_package_owner(desk, scan)["organization"])
    need(at >= scan["checked_at"], "time", "处置时点不能早于扫描")
    label = choose(body["decision"], ("must-fix", "acknowledged", "reviewed-risk"), "处置")
    reason = text(body["rationale"], "复核依据", 1500)
    if not finding["blocking"]:
        need(label == "acknowledged", "decision", "非阻断发现只能确认知悉")
    elif not finding["waivable"]:
        need(label == "must-fix", "decision", "不可例外的发现必须修复")
    else:
        need(label in {"must-fix", "reviewed-risk"}, "decision", "阻断发现必须修复或进入例外复核")
    existing = _decision(desk, scan, finding["id"])
    if existing:
        need((existing["actor"], existing["decision"], existing["rationale"]) == (actor.id, label, reason),
             "conflict", "同次扫描的复核结论不可改写")
        return {**existing, "replayed": True}
    desk.change("INSERT INTO decisions VALUES (?,?,?,?,?,?)",
                scan["id"], finding["id"], label, actor.id, reason, at)
    desk.event(actor, at, "review-finding", scan["id"], finding=finding["id"], decision=label)
    return {"scan": scan["id"], "finding": finding["id"], "decision": label, "replayed": False}


def request_exception(desk, actor, at, body):
    fields(body, ("id", "scan", "finding", "expires", "justification", "control", "package_digest"))
    id_value = identifier(body["id"], "例外编号")
    scan = detect.details(desk, actor, body["scan"])
    finding = detect.finding(desk, scan, body["finding"])
    owner = _package_owner(desk, scan)
    need(owner["id"] == actor.id, "permissions", "例外申请须由该版素材维护人提交")
    need(at >= scan["checked_at"], "time", "例外申请早于扫描")
    need(finding["blocking"] and finding["waivable"], "decision", "该发现没有可申请的例外")
    rule = policy.read(desk, scan["channel"], scan["policy_revision"])
    need(digest(body["package_digest"], "发行包摘要") == json.loads(scan["result"])["package_digest"],
         "integrity", "例外申请的发行包与扫描对应的内容不符")
    document = {
        "package_digest": body["package_digest"],
        "plan": json.loads(scan["result"]).get("plan"),
        "expires": integer(body["expires"], "例外到期"),
        "justification": text(body["justification"], "申请原因"),
        "control": text(body["control"], "暂行管控说明"),
    }
    previous = desk.row("SELECT * FROM exceptions WHERE id=?", id_value)
    if previous:
        need((previous["scan"], previous["finding"], previous["requested_by"], previous["request_body"]) ==
             (scan["id"], finding["id"], actor.id, encode(document)),
             "conflict", "例外编号已绑定另一次申请")
        return {"id": id_value, "replayed": True}
    integer(document["expires"], "例外到期", at + 1, at + rule["exception_limit"])
    desk.change("INSERT INTO exceptions VALUES (?,?,?,?,?,NULL,NULL,NULL,NULL)",
                id_value, scan["id"], finding["id"], actor.id, encode(document))
    desk.event(actor, at, "request-exception", id_value, scan=scan["id"],
               finding=finding["id"], expires=document["expires"])
    return {"id": id_value, "expires": document["expires"], "replayed": False}


def _exception(desk, actor, raw):
    id_value = identifier(raw, "例外编号")
    row = desk.find("SELECT * FROM exceptions WHERE id=?", (id_value,), "例外")
    return row, detect.details(desk, actor, row["scan"]), json.loads(row["request_body"])


def approve_exception(desk, actor, at, body):
    fields(body, ("id",))
    row, scan, request = _exception(desk, actor, body["id"])
    owner = _package_owner(desk, scan)
    actor.require_independent(owner["organization"])
    decision = _decision(desk, scan, row["finding"])
    need(decision is not None and decision["decision"] == "reviewed-risk", "decision", "需先经独立风险复核")
    checker = desk.find("SELECT * FROM members WHERE id=?", (decision["actor"],), "风险复核人")
    need(checker["enabled"], "permissions", "风险复核人已停用")
    actor.require_independent(checker["organization"])
    need(decision["decided_at"] <= at < request["expires"], "time", "例外不在可批准时段")
    need(row["revoked_at"] is None, "decision", "例外已撤回")
    if row["approved_by"] is not None:
        need(row["approved_by"] == actor.id, "conflict", "例外已由其他经办批准")
        return {"id": row["id"], "approved": True, "replayed": True}
    desk.change("UPDATE exceptions SET approved_by=?,approved_at=? WHERE id=?", actor.id, at, row["id"])
    desk.event(actor, at, "approve-exception", row["id"], scan=scan["id"], expires=request["expires"])
    return {"id": row["id"], "approved": True, "replayed": False}


def revoke_exception(desk, actor, at, body):
    fields(body, ("id", "reason"))
    row, scan, _ = _exception(desk, actor, body["id"])
    reason = text(body["reason"], "撤回原因")
    if row["revoked_at"] is not None:
        need(reason == row["revoke_reason"], "conflict", "例外已按其他原因撤回")
        return {"id": row["id"], "revoked_at": row["revoked_at"], "replayed": True}
    need(row["approved_at"] is None or at >= row["approved_at"], "time", "撤回时间早于批准")
    desk.change("UPDATE exceptions SET revoked_at=?,revoke_reason=? WHERE id=?", at, reason, row["id"])
    desk.event(actor, at, "revoke-exception", row["id"], scan=scan["id"])
    return {"id": row["id"], "revoked_at": at, "replayed": False}


def effective_exception(desk, scan, finding, at):
    rows = desk.rows("""
        SELECT e.*,m.enabled AS approver_enabled FROM exceptions AS e JOIN members AS m ON m.id=e.approved_by
        WHERE e.scan=? AND e.finding=? ORDER BY e.approved_at DESC,e.id
    """, scan["id"], finding)
    for row in rows:
        request = json.loads(row["request_body"])
        if (row["approver_enabled"] and row["revoked_at"] is None
                and row["approved_at"] <= at < request["expires"]):
            return {"id": row["id"], "expires": request["expires"], "approved_by": row["approved_by"]}
    return None


def summary(desk, actor, _at, body):
    fields(body, ("scan",))
    scan = detect.details(desk, actor, body["scan"])
    decisions = desk.rows("SELECT * FROM decisions WHERE scan=? ORDER BY finding", scan["id"])
    rows = desk.rows("SELECT * FROM exceptions WHERE scan=? ORDER BY id", scan["id"])
    return {
        "scan": scan["id"],
        "decisions": decisions,
        "exceptions": [
            {**{key: value for key, value in row.items() if key != "request_body"},
             "request": json.loads(row["request_body"])}
            for row in rows
        ],
    }
