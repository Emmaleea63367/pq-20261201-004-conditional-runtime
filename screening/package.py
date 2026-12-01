"""管理不可变的发行清单、本地配置组合及渠道可达范围。"""

import json
import re
from collections import deque

from .input import (
    choose,
    digest,
    encode,
    fields,
    file_name,
    hash_record,
    hash_text,
    identifier,
    indexed,
    integer,
    load_plan,
    need,
    partial_choices,
    profile_entry,
    sequence,
    text,
    unique_ids,
)


AUDIENCES = ("public", "partner", "internal")
MATERIALS = ("video-ref", "captions", "credits", "worksheet", "metadata")
COMPONENT_ROLES = ("player", "caption-reader", "metadata-reader", "support")
SETTING_NAMES = ("caption_source", "metadata_source", "inline_workbook", "remote_fetch")
SETTING_VALUES = {
    "caption_source": ("embedded", "sidecar"),
    "metadata_source": ("sidecar", "embedded"),
    "inline_workbook": (False, True),
    "remote_fetch": (False, True),
}
# 未在某条配置里声明的项采用明确默认；组合后的设置必须完整。
SETTING_DEFAULTS = {
    "caption_source": "sidecar",
    "metadata_source": "sidecar",
    "inline_workbook": False,
    "remote_fetch": False,
}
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
    fields(value, ("id", "product", "version", "build", "role", "requirements", "features"),
           ("activation", "conditions"))
    version(value["version"])
    activation = choose(value.get("activation", "always"), ("always", "conditional"), "组件启用方式")
    raw_conditions = value.get("conditions", {})
    conditions = (partial_choices(raw_conditions, "组件启用条件", SETTING_VALUES)
                  if activation == "conditional" else {})
    need(activation == "conditional" or not raw_conditions, "format", "固定启用的组件不应声明启用条件")
    need(activation == "always" or conditions, "format", "条件组件必须声明具体的启用条件")
    for name, expected in conditions.items():
        need(expected in SETTING_VALUES[name], "format", f"组件启用条件的 {name} 取值不成立")
    return {
        "id": identifier(value["id"], "组件实例"),
        "product": identifier(value["product"], "组件产品"),
        "version": value["version"],
        "build": digest(value["build"], "组件构建摘要"),
        "role": choose(value["role"], COMPONENT_ROLES, "组件用途"),
        "requirements": sorted(unique_ids(value["requirements"], "依赖实例", limit=50)),
        "features": sorted(unique_ids(value["features"], "启用能力", limit=32)),
        "activation": activation,
        "conditions": conditions,
    }


def _route(value):
    fields(value, ("channel", "entries", "assets", "profiles", "allowed"))
    assets = [file_name(item) for item in sequence(value["assets"], "公开对象", limit=1000)]
    need(len(set(assets)) == len(assets), "duplicate", "发行路由重复呈现相同对象")
    return {
        "channel": identifier(value["channel"], "发行渠道"),
        "entries": sorted(unique_ids(value["entries"], "频道入口组件", minimum=1, limit=50)),
        "assets": sorted(assets),
        "profiles": indexed(
            [profile_entry(item, SETTING_VALUES) for item in sequence(value["profiles"], "本地配置", minimum=1, limit=64)],
            "本地配置",
            lambda item: item["id"],
        ),
        "allowed": [load_plan(item, SETTING_VALUES)
                    for item in sequence(value["allowed"], "配置组合", minimum=1, limit=32)],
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
        names = [item["name"] for item in route["allowed"]]
        need(len(names) == len(set(names)), "duplicate", "配置组合名称重复")
        for item in route["allowed"]:
            for entry in item["profiles"]:
                need(entry["profile"] in route["profiles"], "integrity", "配置组合引用了未定义的本地配置")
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


def effective_settings(route, key):
    return route["profiles"][key]["settings"]


def _active(component, current):
    """组件在给定本地设置下是否会启用。"""
    if component["activation"] == "always":
        return True
    return all(current.get(name) == value for name, value in component["conditions"].items())


def variant_components(bundle, channel, settings_value):
    """在具体本地设置下，从入口沿依赖计算实际可达的组件及路径。"""
    route = bundle["routes"].get(channel)
    need(route is not None, "scope", "发行包没有指定渠道")
    pending = deque(([entry] for entry in route["entries"]))
    reached = {}
    while pending:
        trail = pending.popleft()
        end = trail[-1]
        if end in reached:
            continue
        component = bundle["components"][end]
        if not _active(component, settings_value):
            continue
        reached[end] = trail
        pending.extend(trail + [child] for child in component["requirements"])
    return reached


def plans(route):
    """把每条允许的组合展开为具体设置；不修改已登记清单本身。"""
    for key, item in route["profiles"].items():
        for name, value in item["settings"].items():
            need(value in SETTING_VALUES[name], "format", "本地配置的取值不成立")
    expanded = {}
    for plan in route["allowed"]:
        keys = [entry["profile"] for entry in plan["profiles"]]
        merged = dict(SETTING_DEFAULTS)
        origin = {}
        reviews = {}
        for key in keys:
            for name, value in effective_settings(route, key).items():
                need(name not in origin or origin[name] == key, "integrity", "配置组合含互相冲突的设置项")
                merged[name] = value
                origin[name] = key
            reviews[key] = next(entry["review"] for entry in plan["profiles"] if entry["profile"] == key)
        expanded[plan["name"]] = {
            "name": plan["name"],
            "settings": merged,
            "origins": origin,
            "reviews": reviews,
            "complete": all(review == "reviewed" for review in reviews.values()),
        }
    return expanded


def plan(bundle, channel, name):
    route = bundle["routes"].get(channel)
    need(route is not None, "scope", "发行包没有指定渠道")
    available = plans(route)
    need(name in available, "scope", "发行包没有该配置组合")
    return available[name]


def variant_fingerprint(bundle, channel, name):
    """一个渠道下具体配置变体的稳定指纹。"""
    current = plan(bundle, channel, name)
    return hash_record({"package": bundle["id"], "revision": bundle["revision"],
                        "channel": channel, "plan": name, "settings": current["settings"]})



def visible_assets(bundle, channel):
    route = bundle["routes"].get(channel)
    need(route is not None, "scope", "发行包没有指定渠道")
    return [bundle["assets"][name] for name in route["assets"]]
