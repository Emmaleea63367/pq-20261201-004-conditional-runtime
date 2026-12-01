"""管理本地公告、回补证据及适用范围。"""

import json

from .input import choose, digest, encode, fields, hash_record, identifier, indexed, integer, need, sequence, text, unique_ids
from .package import COMPONENT_ROLES, version


LEVELS = ("low", "moderate", "high", "critical")
FAMILIES = ("input-validation", "unsafe-default", "information-disclosure", "lifecycle")


def _interval(value):
    fields(value, ("start", "end"))
    lower = version(value["start"])
    upper = version(value["end"])
    need(lower < upper, "format", "公告版本上界必须大于下界")
    return {"start": value["start"], "end": value["end"]}


def _backport(value):
    fields(value, ("version", "build", "reference"))
    version(value["version"])
    return {
        "version": value["version"],
        "build": digest(value["build"], "已回补构建摘要"),
        "reference": identifier(value["reference"], "维护者修复证明编号"),
    }


def normalize_notice(value):
    fields(
        value,
        ("id", "revision", "product", "family", "severity", "status", "title", "ranges",
         "roles", "features", "backports"),
    )
    status = choose(value["status"], ("active", "withdrawn"), "公告状态")
    ranges = sorted((_interval(item) for item in sequence(value["ranges"], "版本范围", limit=25)),
                    key=lambda item: version(item["start"]))
    need(status != "active" or ranges, "format", "活动公告需要版本范围")
    for former, later in zip(ranges, ranges[1:]):
        need(version(former["end"]) <= version(later["start"]), "format", "公告版本范围重叠")
    roles = [choose(item, COMPONENT_ROLES, "适用组件用途")
             for item in sequence(value["roles"], "用途范围", limit=len(COMPONENT_ROLES))]
    need(len(set(roles)) == len(roles), "duplicate", "适用用途重复")
    mapping = {}
    for item in sequence(value["backports"], "回补构建", limit=100):
        port = _backport(item)
        key = (port["version"], port["build"])
        need(key not in mapping, "duplicate", "回补构建重复")
        need(any(version(r["start"]) <= version(port["version"]) < version(r["end"]) for r in ranges),
             "format", "回补构建不在本公告受影响的范围内")
        mapping[key] = port
    return {
        "id": identifier(value["id"], "公告"),
        "revision": integer(value["revision"], "公告号内版次", 1),
        "product": identifier(value["product"], "公告产品"),
        "family": choose(value["family"], FAMILIES, "缺陷类别"),
        "severity": choose(value["severity"], LEVELS, "严重程度"),
        "status": status,
        "title": text(value["title"], "公告说明", 200),
        "ranges": ranges,
        "roles": sorted(roles),
        "features": sorted(unique_ids(value["features"], "公告要求启用的能力", limit=32)),
        "backports": [mapping[key] for key in sorted(mapping)],
    }


def head(desk):
    return desk.row("SELECT sequence,digest,received_at FROM catalogue ORDER BY sequence DESC LIMIT 1")


def publish_feed(desk, actor, at, body):
    fields(body, ("sequence", "previous", "notices"))
    need(actor.channel is None, "scope", "公告维护需全局安全权限")
    seq = integer(body["sequence"], "公告批次", 1)
    previous = body["previous"]
    if seq == 1:
        need(previous is None, "format", "第一批无需前序摘要")
    else:
        digest(previous, "前序公告批次摘要")
    incoming = indexed(
        [normalize_notice(item) for item in sequence(body["notices"], "公告", minimum=1, limit=500)],
        "公告",
        lambda n: n["id"],
    )
    payload = {"sequence": seq, "previous": previous, "notices": list(sorted(incoming.values(), key=lambda n: n["id"]))}
    checksum = hash_record(payload)
    existing = desk.row("SELECT digest FROM catalogue WHERE sequence=?", seq)
    if existing:
        need(existing["digest"] == checksum, "conflict", "同序号公告已经有其他内容")
        return {"sequence": seq, "digest": checksum, "replayed": True}
    latest = head(desk)
    need(seq == (latest["sequence"] + 1 if latest else 1), "conflict", "公告批次序号有缺口")
    need(previous == (latest["digest"] if latest else None), "conflict", "前序公告摘要不符")
    for item in incoming.values():
        prior = desk.scalar("SELECT body FROM advisories WHERE id=? ORDER BY revision DESC LIMIT 1", item["id"])
        previous_notice = json.loads(prior) if prior else None
        need(item["revision"] == (previous_notice["revision"] + 1 if previous_notice else 1),
             "conflict", "公告修订必须承接前版")
        if previous_notice:
            need(item["product"] == previous_notice["product"] and item["family"] == previous_notice["family"],
                 "conflict", "公告不能换用其他产品或缺陷类别")
        else:
            need(item["status"] == "active", "format", "公告首次发布必须处于活动状态")
    desk.change("INSERT INTO catalogue VALUES (?,?,?,?)", seq, checksum, encode(payload), at)
    for item in incoming.values():
        desk.change("INSERT INTO advisories VALUES (?,?,?,?)",
                    item["id"], item["revision"], seq, encode(item))
    desk.event(actor, at, "publish-feed", str(seq), notices=len(incoming), digest=checksum)
    return {"sequence": seq, "digest": checksum, "replayed": False}


def as_of(desk, seq):
    items = desk.rows("""
        SELECT a.body FROM advisories AS a JOIN (
            SELECT id,MAX(revision) AS rev FROM advisories WHERE sequence<=? GROUP BY id
        ) AS latest ON a.id=latest.id AND a.revision=latest.rev ORDER BY a.id
    """, seq)
    return [json.loads(item["body"]) for item in items]


def classification(notice, component):
    if notice["product"] != component["product"] or notice["status"] != "active":
        return None
    current = version(component["version"])
    if not any(version(item["start"]) <= current < version(item["end"]) for item in notice["ranges"]):
        return None
    if notice["roles"] and component["role"] not in notice["roles"]:
        return "role-excluded"
    if not set(notice["features"]) <= set(component["features"]):
        return "feature-disabled"
    for approved in notice["backports"]:
        if (approved["version"], approved["build"]) == (component["version"], component["build"]):
            return "confirmed-backport"
    return "affected"



def history(desk, actor, _at, body):
    fields(body, ("id",), ("limit", "below"))
    id_value = identifier(body["id"], "公告")
    limit = integer(body.get("limit", 25), "记录数", 1, 100)
    below = integer(body.get("below", 2**53 - 1), "版次游标", 1)
    need(actor.channel is None, "scope", "公告历史需要全局权限")
    rows = desk.rows(
        "SELECT body,sequence FROM advisories WHERE id=? AND revision<? ORDER BY revision DESC LIMIT ?",
        id_value, below, limit + 1,
    )
    results = [{"sequence": row["sequence"], **json.loads(row["body"])} for row in rows[:limit]]
    return {"items": results, "below": results[-1]["revision"] if len(rows) > limit else None}
