"""管理发行渠道契约及其历史版本。"""

import json

from .catalog import LEVELS
from .input import choose, encode, fields, flag, hash_record, identifier, integer, need, settings
from .package import AUDIENCES, SETTING_VALUES


def normalize(body):
    fields(body, ("id", "revision", "audience", "minimum_block", "allow_remote", "allow_workbook",
                  "allow_exceptions", "exception_limit", "catalog_max_age", "scan_max_age"),
           ("settings",))
    rule = {
        "id": identifier(body["id"], "发行渠道"),
        "revision": integer(body["revision"], "策略版次", 1),
        "audience": choose(body["audience"], AUDIENCES, "受众"),
        "minimum_block": choose(body["minimum_block"], LEVELS, "最低阻断级别"),
        "allow_remote": flag(body["allow_remote"], "允许远程资料"),
        "allow_workbook": flag(body["allow_workbook"], "允许附制作用工作簿"),
        "allow_exceptions": flag(body["allow_exceptions"], "允许例外"),
        "exception_limit": integer(body["exception_limit"], "例外最长有效秒数", 1, 7 * 86400),
        "catalog_max_age": integer(body["catalog_max_age"], "公告最长有效秒数", 1, 90 * 86400),
        "scan_max_age": integer(body["scan_max_age"], "扫描最长有效秒数", 1, 30 * 86400),
        "settings": settings(body.get("settings", {}), "渠道允许的本地设置", SETTING_VALUES),
    }
    need(not rule["settings"].get("remote_fetch") or rule["allow_remote"],
         "format", "渠道标签允许远程资料时才能在设置中启用远程加载")
    need(not rule["settings"].get("inline_workbook") or rule["allow_workbook"],
         "format", "渠道标签允许工作簿时才能在设置中启用内嵌工作簿")
    return rule


def read(desk, channel, revision=None):
    identifier(channel, "发行渠道")
    if revision is None:
        row = desk.find("SELECT body FROM channels WHERE id=?", (channel,), "当前策略")
    else:
        row = desk.find("SELECT body FROM channel_history WHERE id=? AND revision=?", (channel, revision), "历史策略")
    rule = json.loads(row["body"])
    rule.setdefault("settings", {})
    return rule


def install(desk, actor, at, body):
    rule = normalize(body)
    channel = rule["id"]
    revision = rule["revision"]
    actor.require_scope(channel)
    existing = desk.row("SELECT * FROM channels WHERE id=?", channel)
    if existing and existing["revision"] == revision:
        need(existing["body"] == encode(rule), "conflict", "同一策略版次不能替换")
        return {"id": channel, "revision": revision, "digest": hash_record(rule), "replayed": True}
    need(revision == (existing["revision"] + 1 if existing else 1), "conflict", "策略版次有缺口")
    desk.change("INSERT INTO channel_history VALUES (?,?,?,?)", channel, revision, encode(rule), at)
    desk.change("""
        INSERT INTO channels VALUES (?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,body=excluded.body,updated_at=excluded.updated_at
    """, channel, revision, encode(rule), at)
    desk.event(actor, at, "install-policy", channel, revision=revision, digest=hash_record(rule))
    return {"id": channel, "revision": revision, "digest": hash_record(rule), "replayed": False}


def read(desk, channel, revision=None):
    identifier(channel, "发行渠道")
    if revision is None:
        row = desk.find("SELECT body FROM channels WHERE id=?", (channel,), "当前策略")
    else:
        row = desk.find("SELECT body FROM channel_history WHERE id=? AND revision=?", (channel, revision), "历史策略")
    return json.loads(row["body"])


def show(desk, actor, _at, body):
    fields(body, ("id",), ("revision",))
    channel = identifier(body["id"], "发行渠道")
    actor.require_scope(channel)
    revision = body.get("revision")
    if revision is not None:
        integer(revision, "策略版次", 1)
    return read(desk, channel, revision)


def meets_limit(severity, rule):
    return LEVELS.index(severity) >= LEVELS.index(rule["minimum_block"])


def allows_material(asset, rule):
    return AUDIENCES.index(asset["classification"]) <= AUDIENCES.index(rule["audience"])
