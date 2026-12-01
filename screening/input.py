"""校验编辑与发行审查台之间交换的记录。"""

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path


class Rejected(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def need(condition, code, message):
    if not condition:
        raise Rejected(code, message)


def fields(value, required, optional=()):
    need(isinstance(value, Mapping), "format", "记录必须为对象")
    missing = set(required).difference(value)
    extra = set(value).difference(required, optional)
    need(not missing, "format", "缺失字段：" + ", ".join(sorted(missing)))
    need(not extra, "format", "未知字段：" + ", ".join(sorted(extra)))
    return value


def identifier(value, field):
    need(
        isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value),
        "format",
        f"{field}必须为小写标识符",
    )
    return value


def text(value, field, limit=1000):
    need(
        isinstance(value, str) and 0 < len(value) <= limit and "\x00" not in value,
        "format",
        f"{field}应为非空文本（最多 {limit} 字符）",
    )
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise Rejected("format", f"{field}含无效 Unicode 字符") from error
    return value


def choose(value, options, field):
    need(isinstance(value, str) and value in options, "format", f"{field}不在可选范围内")
    return value


def flag(value, field):
    need(type(value) is bool, "format", f"{field}应为布尔值")
    return value


def integer(value, field, low=0, high=2**53 - 1):
    need(type(value) is int and low <= value <= high, "format", f"{field}超出整数范围")
    return value


def digest(value, field):
    need(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value),
         "format", f"{field}应为 SHA-256 十六进制摘要")
    return value


def sequence(value, field, *, limit=1000, minimum=0):
    need(isinstance(value, list) and minimum <= len(value) <= limit, "format", f"{field}长度不合规")
    return value


def unique_ids(values, field, *, limit=1000, minimum=0):
    ids = [identifier(item, field) for item in sequence(values, field, limit=limit, minimum=minimum)]
    need(len(ids) == len(set(ids)), "duplicate", f"{field}含重复标识")
    return ids


def file_name(value):
    value = text(value, "发行包对象名", 180)
    parts = value.split("/")
    need(
        len(parts) <= 12
        and all(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,79}", part) for part in parts)
        and all(not part.endswith(".") for part in parts),
        "format",
        "发行包对象名应为小写相对名称",
    )
    return value


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))


def hash_record(value):
    return hashlib.sha256(encode(value).encode("utf-8")).hexdigest()


def hash_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _strict_object(pairs):
    obj = {}
    for key, value in pairs:
        need(key not in obj, "duplicate", "来件包含重复的对象字段")
        obj[key] = value
    return obj


def _nonfinite(raw):
    raise Rejected("format", f"JSON 数值 {raw} 不受支持")


def read_json(path, limit=8 * 1024 * 1024):
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    need(len(raw) <= limit, "limit", "来件超过输入限制")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object, parse_constant=_nonfinite)
    except (ValueError, RecursionError) as error:
        if isinstance(error, Rejected):
            raise
        raise Rejected("format", "来件应为深度有限的 UTF-8 JSON") from error


def indexed(values, field, key):
    result = {}
    for value in values:
        index = key(value)
        need(index not in result, "duplicate", f"{field}编号重复")
        result[index] = value
    return result


def choosing(value, field, allowed):
    """确认切换项取值属于该设置声明的范围（区分布尔与文本）。"""
    need(
        any(type(option) is type(value) and option == value for option in allowed),
        "format",
        f"{field}的取值不在可选范围内",
    )
    return value


def settings(value, field, allowed):
    """校验一组明确的本地切换项；所有设置项必须完整给出确定取值。"""
    need(isinstance(value, Mapping), "format", f"{field}应为对象")
    need(not set(value).difference(allowed), "format", f"{field}含未知设置项")
    missing = set(allowed).difference(value)
    need(not missing, "format", f"{field}缺少切换项：" + ", ".join(sorted(missing)))
    return {name: choosing(value[name], f"{field}的 {name}", allowed[name]) for name in allowed}


def partial_choices(value, field, allowed):
    """只约束列出的切换项，缺项表示不因该设置启用。"""
    need(isinstance(value, Mapping), "format", f"{field}应为对象")
    need(not set(value).difference(allowed), "format", f"{field}含未知设置项")
    need(value, "format", f"{field}至少需要一项具体条件")
    return {name: choosing(value[name], f"{field}的 {name}", allowed[name]) for name in value}


def profile_entry(value, allowed):
    """一段明确的本地设置；只声明它负责切换的项，供组合时合并。"""
    fields(value, ("id", "label", "settings"))
    label = text(value["label"], "配置说明", 160)
    return {
        "id": identifier(value["id"], "配置编号"),
        "label": label,
        "settings": partial_choices(value["settings"], "本地配置", allowed),
    }


def load_plan(value, allowed):
    """允许的配置组合：只能是已列出配置的明确组合。"""
    fields(value, ("name", "profiles"))
    name = identifier(value["name"], "组合名称")
    entries = sequence(value["profiles"], "配置组合", minimum=1, limit=64)
    profiles = []
    for entry in entries:
        fields(entry, ("profile", "review"))
        profiles.append({
            "profile": identifier(entry["profile"], "配置编号"),
            "review": choose(entry["review"], ("reviewed", "provisional"), "配置复核状态"),
        })
    ids = [item["profile"] for item in profiles]
    need(len(ids) == len(set(ids)), "duplicate", "配置组合含重复配置")
    return {"name": name, "profiles": profiles}


def settings_key(value, names):
    return tuple(value[name] for name in names)
