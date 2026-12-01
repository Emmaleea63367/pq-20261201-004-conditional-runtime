"""管理不可变的发行清单及渠道可达范围。"""

import json
import re
from collections import deque

from .input import (
    choose,
    digest,
    encode,
    fields,
    file_name,
    flag,
    hash_record,
    hash_text,
    identifier,
    indexed,
    integer,
    need,
    sequence,
    text,
    unique_ids,
)


AUDIENCES = ("public", "partner", "internal")
MATERIALS = ("video-ref", "captions", "credits", "worksheet", "metadata")
COMPONENT_ROLES = ("player", "caption-reader", "metadata-reader", "support")
VERSION_SHAPE = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")


def version(raw):
    match = VERSION_SHAPE.fullmatch(raw) if isinstance(raw, str) else None
    need(match is not None, "format", "版本必须是三段正式数值版本")
    return tuple(map(int, match.groups()))


def _asset(value):
    fields(value, ("name", "kind", "classification", "sha256", "content"))
    name = file_name(value["name"])
    content = text(value["content"], "合成素材内容", 16_000)
    checksum = digest(value["sha256"], "素材摘要")
    need(checksum == hash_text(content), "integrity", f"素材内容与摘要不符：{name}")
    return {
        "name": name,
        "kind": choose(value["kind"], MATERIALS, "素材类别"),
        "classification": choose(value["classification"], AUDIENCES, "素材敏感范围"),
        "sha256": checksum,
        "content": content,
    }


def _component(value):
    fields(value, ("id", "product", "version", "build", "role", "requirements", "features"))
    version(value["version"])
    return {
        "id": identifier(value["id"], "组件实例"),
        "product": identifier(value["product"], "组件产品"),
        "version": value["version"],
        "build": digest(value["build"], "组件构建摘要"),
        "role": choose(value["role"], COMPONENT_ROLES, "组件用途"),
        "requirements": sorted(unique_ids(value["requirements"], "依赖实例", limit=50)),
        "features": sorted(unique_ids(value["features"], "启用能力", limit=32)),
    }


def _route(value):
    fields(value, ("channel", "entries", "assets", "remote_fetch", "inline_workbook"))
    assets = [file_name(item) for item in sequence(value["assets"], "公开对象", limit=1000)]
    need(len(set(assets)) == len(assets), "duplicate", "发行路由重复呈现相同对象")
    return {
        "channel": identifier(value["channel"], "发行渠道"),
        "entries": sorted(unique_ids(value["entries"], "频道入口组件", minimum=1, limit=50)),
        "assets": sorted(assets),
        "remote_fetch": flag(value["remote_fetch"], "素材远程加载"),
        "inline_workbook": flag(value["inline_workbook"], "制作工作簿跟随发行"),
    }


def _check_dependencies(components):
    for component in components.values():
        need(
            all(key in components for key in component["requirements"]),
            "integrity",
            "组件依赖必须在发行清单中有具体实例",
        )
    inbound = dict.fromkeys(components, 0)
    for component in components.values():
        for req in component["requirements"]:
            inbound[req] += 1
    pending = deque(key for key, value in inbound.items() if value == 0)
    visited = 0
    while pending:
        key = pending.popleft()
        visited += 1
        for child in components[key]["requirements"]:
            inbound[child] -= 1
            if inbound[child] == 0:
                pending.append(child)
    need(visited == len(components), "integrity", "依赖关系含循环")


def normalize(body):
    fields(body, ("id", "revision", "parent", "show", "assets", "components", "routes"))
    id_value = identifier(body["id"], "发行包")
    revision = integer(body["revision"], "发行包版次", 1)
    parent = body["parent"]
    if revision == 1:
        need(parent is None, "format", "首版不应附父版摘要")
    else:
        digest(parent, "父版摘要")
    assets = indexed(
        [_asset(item) for item in sequence(body["assets"], "发行对象", minimum=1, limit=800)],
        "发行对象",
        lambda item: item["name"],
    )
    components = indexed(
        [_component(item) for item in sequence(body["components"], "组件清单", minimum=1, limit=500)],
        "组件实例",
        lambda item: item["id"],
    )
    routes = indexed(
        [_route(item) for item in sequence(body["routes"], "渠道路由", minimum=1, limit=50)],
        "渠道路由",
        lambda item: item["channel"],
    )
    _check_dependencies(components)
    for route in routes.values():
        need(set(route["entries"]) <= components.keys(), "integrity", "发行入口所指实例缺失")
        need(set(route["assets"]) <= assets.keys(), "integrity", "发行路由引用的素材缺失")
        need(route["assets"], "integrity", "发行路由应至少含一项素材")
    return {
        "id": id_value,
        "revision": revision,
        "parent": parent,
        "show": text(body["show"], "节目", 160),
        "assets": {key: assets[key] for key in sorted(assets)},
        "components": {key: components[key] for key in sorted(components)},
        "routes": {key: routes[key] for key in sorted(routes)},
    }


def load(desk, id_value, revision):
    row = desk.find(
        "SELECT * FROM packages WHERE id=? AND revision=?",
        (identifier(id_value, "发行包"), integer(revision, "发行包版次", 1)),
        "发行包版次",
    )
    return row, json.loads(row["body"])


def register(desk, actor, at, body):
    normalized = normalize(body)
    id_value = normalized["id"]
    revision = normalized["revision"]
    for channel in normalized["routes"]:
        actor.require_scope(channel)
        desk.find("SELECT id FROM channels WHERE id=?", (channel,), "发行渠道")
    fingerprint = hash_record(normalized)
    existing = desk.row("SELECT * FROM packages WHERE id=? AND revision=?", id_value, revision)
    if existing:
        need(existing["digest"] == fingerprint and existing["owner"] == actor.id,
             "conflict", "已登记版次不接受换经办或替换内容")
        return {"id": id_value, "revision": revision, "digest": fingerprint, "replayed": True}
    latest = desk.row("SELECT * FROM packages WHERE id=? ORDER BY revision DESC LIMIT 1", id_value)
    need(revision == (latest["revision"] + 1 if latest else 1), "conflict", "发行包版次有缺口")
    if latest is not None:
        need(latest["owner"] == actor.id, "permissions", "后续修订须由原维护人登记")
        need(normalized["parent"] == latest["digest"], "conflict", "发行包修订基线已变化")
        need(normalized["show"] == json.loads(latest["body"])["show"], "conflict", "节目身份不可移用")
    desk.change("INSERT INTO packages VALUES (?,?,?,?,?,?)", id_value, revision, fingerprint,
                encode(normalized), actor.id, at)
    desk.event(actor, at, "register-package", id_value, revision=revision, digest=fingerprint)
    return {"id": id_value, "revision": revision, "digest": fingerprint, "replayed": False}


def reachability(bundle, channel):
    route = bundle["routes"].get(channel)
    need(route is not None, "scope", "发行包没有指定渠道")
    pending = deque(([entry] for entry in route["entries"]))
    reached = {}
    while pending:
        trail = pending.popleft()
        end = trail[-1]
        if end in reached:
            continue
        reached[end] = trail
        pending.extend(trail + [child] for child in bundle["components"][end]["requirements"])
    return reached


def visible_assets(bundle, channel):
    route = bundle["routes"].get(channel)
    need(route is not None, "scope", "发行包没有指定渠道")
    return [bundle["assets"][name] for name in route["assets"]]
