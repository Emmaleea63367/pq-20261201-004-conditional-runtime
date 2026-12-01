"""记录修复过程，直至原发现得到独立核验，并确认覆盖所有相关配置变体。"""

import json

from . import catalog, detect, package, policy
from .input import choose, digest, encode, fields, identifier, integer, need, text


KINDS = ("upgrade", "backport", "remove-component", "disable-feature", "disable-setting",
         "restrict-asset", "remove-asset", "disable-route-setting")


def _matching(kind, finding):
    category = finding["category"]
    if category == "component-advisory":
        return kind in {"upgrade", "backport", "remove-component", "disable-feature", "disable-setting"}
    if category in {"audience-exposure", "workbook-exposure"}:
        return kind in {"restrict-asset", "remove-asset"}
    return kind in {"disable-setting", "disable-route-setting"}


def create(desk, actor, at, body):
    fields(body, ("id", "scan", "finding", "kind", "note"))
    id_value = identifier(body["id"], "修复单")
    scan = detect.details(desk, actor, body["scan"])
    finding = detect.finding(desk, scan, body["finding"])
    kind = choose(body["kind"], KINDS, "修复目标")
    note = text(body["note"], "修复说明")
    need(_matching(kind, finding), "decision", "修复目标与发现类别不符")
    need(at >= scan["checked_at"], "time", "修复单不能早于扫描")
    resolution = {"kind": kind, "note": note}
    previous = desk.row("SELECT * FROM repairs WHERE id=?", id_value)
    if previous:
        need(
            (previous["scan"], previous["finding"], previous["opened_by"], previous["resolution"])
            == (scan["id"], finding["id"], actor.id, encode(resolution)),
            "conflict",
            "修复单编号已使用",
        )
        return {"id": id_value, "replayed": True}
    duplicate = desk.scalar(
        "SELECT id FROM repairs WHERE scan=? AND finding=? AND closed_at IS NULL AND dropped_at IS NULL",
        scan["id"], finding["id"],
    )
    need(duplicate is None, "conflict", "该发现已有未结修复单")
    desk.change(
        "INSERT INTO repairs(id,scan,finding,opened_at,opened_by,resolution) VALUES (?,?,?,?,?,?)",
        id_value, scan["id"], finding["id"], at, actor.id, encode(resolution),
    )
    desk.event(actor, at, "open-repair", id_value, scan=scan["id"], finding=finding["id"], kind=kind)
    return {"id": id_value, "replayed": False}


def _load(desk, actor, raw):
    id_value = identifier(raw, "修复单")
    row = desk.find("SELECT * FROM repairs WHERE id=?", (id_value,), "修复单")
    source = detect.details(desk, actor, row["scan"])
    return row, source, json.loads(row["resolution"])


def _open(row):
    need(row["closed_at"] is None and row["dropped_at"] is None, "state", "修复单已经收口")


def _settings(bundle, scan):
    return package.plan(bundle, scan["channel"], json.loads(scan["result"])["plan"])["settings"]


def _check_change(desk, base, newer, finding, kind):
    _, after = package.load(desk, newer["package"], newer["package_revision"])
    _, before = package.load(desk, base["package"], base["package_revision"])
    channel = base["channel"]
    selected = _settings(after, newer)
    item = finding["subject"]
    evidence = finding["evidence"]
    if finding["category"] == "component-advisory":
        current = after["components"].get(item)
        original = before["components"][item]
        notice = json.loads(desk.find(
            "SELECT body FROM advisories WHERE id=? AND revision=?",
            (evidence["advisory"], evidence["notice_revision"]), "原始公告",
        )["body"])
        if kind == "remove-component":
            still_reached = package.variant_components(after, channel, selected)
            candidates = [after["components"][key] for key in still_reached]
            need(item not in still_reached and not any(
                catalog.classification(notice, component) == "affected" for component in candidates
            ), "repair", "原暴露路径或其他等效组件仍然可达")
            return "path-removed"
        need(current is not None, "repair", "修复方案需要检查同一组件身份")
        need(current["product"] == original["product"], "repair", "修复方案不接受换用其他组件身份")
        if kind == "upgrade":
            need(
                package.version(current["version"]) > package.version(original["version"])
                and catalog.classification(notice, current) is None,
                "repair",
                "新组件版本没有离开原公告受影响范围",
            )
            return "version-outside-range"
        if kind == "backport":
            current_notices = {n["id"]: n for n in catalog.as_of(desk, newer["catalog_sequence"])}
            newer_notice = current_notices.get(evidence["advisory"])
            need(
                newer_notice is not None
                and current["version"] == original["version"]
                and current["build"] != original["build"]
                and catalog.classification(newer_notice, current) == "confirmed-backport",
                "repair",
                "缺少精确构建的受信回补依据",
            )
            return "exact-build-backport"
        if kind == "disable-setting":
            need(item not in package.variant_components(after, channel, selected),
                 "repair", "当前配置下原组件仍然可达")
            return "setting-disabled"
        need(catalog.classification(notice, current) == "feature-disabled",
             "repair", "预定限制的组件能力仍然启用，或变动改变了原核验范围")
        return "feature-disabled"
    if finding["category"] in {"audience-exposure", "workbook-exposure"}:
        route = after["routes"][channel]
        if kind == "remove-asset":
            need(item not in route["assets"], "repair", "素材仍在发布范围")
            return "asset-removed"
        need(item in route["assets"] and item in after["assets"], "repair", "该目标需要继续提供经过处置的素材")
        revised = after["assets"][item]
        old_policy = policy.read(desk, channel, base["policy_revision"])
        need(revised["sha256"] != evidence["sha256"] and policy.allows_material(revised, old_policy),
             "repair", "素材需要按原受众约束提交已处置的内容")
        if finding["category"] == "workbook-exposure":
            need(revised["kind"] != "worksheet", "repair", "制作工作簿仍混在发行对象中")
        return "asset-replaced"
    setting = finding["evidence"].get("setting")
    if setting is None:
        setting = "remote_fetch" if finding["category"] == "remote-loading" else "inline_workbook"
    need(selected[setting] is False, "repair", "仍未关闭对应设置")
    return "setting-disabled"


def _verify_candidate(desk, row, base, candidate, kind):
    need(
        candidate["package"] == base["package"] and candidate["channel"] == base["channel"]
        and candidate["package_revision"] > base["package_revision"]
        and candidate["checked_at"] >= base["checked_at"],
        "scope",
        "候选扫描需覆盖本渠道后来登记的发行包",
    )
    finding = detect.finding(desk, base, row["finding"])
    reason = _check_change(desk, base, candidate, finding, kind)
    conflicts = [
        result for result in json.loads(candidate["result"])["findings"]
        if result["blocking"] and result["subject"] == finding["subject"]
        and result["category"] == finding["category"]
    ]
    need(not conflicts, "repair", "候选扫描对原对象仍有同类阻断发现")
    return reason


def _candidate_plan(base, candidate):
    """配置相关的发现只能在同一配置变体下核验，切换配置不能借旧结论收口。"""
    return json.loads(candidate["result"]).get("plan") == json.loads(base["result"]).get("plan")


def submit(desk, actor, at, body):
    fields(body, ("id", "candidate"))
    row, base, resolution = _load(desk, actor, body["id"])
    _open(row)
    candidate = detect.details(desk, actor, body["candidate"])
    owner, _ = package.load(desk, candidate["package"], candidate["package_revision"])
    need(owner["owner"] == actor.id, "permissions", "候选须由相应发行包维护人提交")
    need(at >= max(candidate["checked_at"], row["opened_at"]), "time", "候选登记时点太早")
    need(_candidate_plan(base, candidate), "scope", "候选扫描须覆盖原发现所在的配置变体")
    reason = _verify_candidate(desk, row, base, candidate, resolution["kind"])
    if row["candidate"] is not None:
        earlier = detect.details(desk, actor, row["candidate"])
        need(earlier["checked_at"] <= candidate["checked_at"]
             and earlier["package_revision"] <= candidate["package_revision"],
             "conflict", "候选不能倒退审查依据")
        if earlier["id"] == candidate["id"]:
            return {"id": row["id"], "candidate": earlier["id"], "evidence": reason, "replayed": True}
    desk.change("UPDATE repairs SET candidate=?,proposed_at=? WHERE id=?", candidate["id"], at, row["id"])
    desk.event(actor, at, "submit-repair", row["id"], candidate=candidate["id"], evidence=reason)
    return {"id": row["id"], "candidate": candidate["id"], "evidence": reason, "replayed": False}


def confirm(desk, actor, at, body):
    fields(body, ("id", "candidate", "digest", "note"))
    row, base, resolution = _load(desk, actor, body["id"])
    _open(row)
    candidate = detect.details(desk, actor, body["candidate"])
    note = text(body["note"], "独立复核说明")
    need(candidate["id"] == row["candidate"], "conflict", "候选结论已经变化")
    need(at >= row["proposed_at"], "time", "复核早于候选提交")
    pkg, _ = package.load(desk, candidate["package"], candidate["package_revision"])
    owner = desk.find("SELECT organization FROM members WHERE id=?", (pkg["owner"],), "素材维护人")
    actor.require_independent(owner["organization"])
    need(digest(body["digest"], "候选发行包摘要") == pkg["digest"], "integrity", "候选包摘要不同")
    current = catalog.head(desk)
    rule = policy.read(desk, candidate["channel"])
    need(current["sequence"] == candidate["catalog_sequence"]
         and rule["revision"] == candidate["policy_revision"],
         "stale", "修复复核需要按当前策略与公告重新扫描")
    reason = _verify_candidate(desk, row, base, candidate, resolution["kind"])
    need(_candidate_plan(base, candidate), "scope", "修复复核须在同一配置变体下完成")
    desk.change("UPDATE repairs SET closed_by=?,closed_at=?,close_note=? WHERE id=?", actor.id, at, note, row["id"])
    desk.event(actor, at, "confirm-repair", row["id"], candidate=candidate["id"], evidence=reason)
    return {"id": row["id"], "closed": True, "candidate": candidate["id"], "evidence": reason}


def drop(desk, actor, at, body):
    fields(body, ("id", "reason"))
    row, _, _ = _load(desk, actor, body["id"])
    _open(row)
    why = text(body["reason"], "终止修复依据")
    need(at >= max(row["opened_at"], row["proposed_at"] or 0), "time", "终止时点早于已有修复事实")
    desk.change("UPDATE repairs SET dropped_at=?,drop_note=? WHERE id=?", at, why, row["id"])
    desk.event(actor, at, "drop-repair", row["id"], scan=row["scan"])
    return {"id": row["id"], "closed": False, "dropped": True}


def show(desk, actor, _at, body):
    fields(body, ("id",))
    row, source, resolution = _load(desk, actor, body["id"])
    return {
        **{key: value for key, value in row.items() if key != "resolution"},
        "resolution": resolution,
        "channel": source["channel"],
        "state": "confirmed" if row["closed_at"] is not None
        else "dropped" if row["dropped_at"] is not None
        else "candidate-submitted" if row["candidate"] else "open",
    }


def search(desk, actor, _at, body):
    fields(body, ("channel",), ("state", "after", "limit"))
    channel = identifier(body["channel"], "发行渠道")
    actor.require_scope(channel)
    limit = integer(body.get("limit", 25), "页长度", 1, 100)
    after = identifier(body["after"], "修复单游标") if "after" in body else ""
    stage = body.get("state")
    if stage is not None:
        choose(stage, ("open", "candidate-submitted", "confirmed", "dropped"), "修复状态")
    rows = desk.rows("""
        WITH listing AS (
            SELECT r.id,r.scan,r.finding,r.candidate,r.resolution,
                CASE WHEN r.closed_at IS NOT NULL THEN 'confirmed'
                     WHEN r.dropped_at IS NOT NULL THEN 'dropped'
                     WHEN r.candidate IS NOT NULL THEN 'candidate-submitted'
                     ELSE 'open' END AS state
            FROM repairs AS r JOIN scans AS s ON s.id=r.scan
            WHERE s.channel=? AND r.id>?
        )
        SELECT * FROM listing WHERE (? IS NULL OR state=?) ORDER BY id LIMIT ?
    """, channel, after, stage, stage, limit + 1)
    found = [{**row, "resolution": json.loads(row["resolution"])} for row in rows[:limit]]
    return {"items": found, "next": found[-1]["id"] if len(rows) > limit else None}
