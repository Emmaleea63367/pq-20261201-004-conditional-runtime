"""管理事务、角色和审查事实的持久化。"""

import contextlib
import os
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path

from .input import choose, encode, fields, hash_record, identifier, integer, need


ROLE_NAMES = {"security", "editor", "analyst", "publisher", "auditor"}
SCHEMA = """
CREATE TABLE desks (name TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE members (
  id TEXT PRIMARY KEY, organization TEXT NOT NULL, role TEXT NOT NULL, channel TEXT,
  enabled INTEGER NOT NULL, enrolled_at INTEGER NOT NULL
);
CREATE TABLE packages (
  id TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL UNIQUE,
  body TEXT NOT NULL, owner TEXT NOT NULL REFERENCES members(id), received_at INTEGER NOT NULL,
  PRIMARY KEY(id, revision)
);
CREATE TABLE channels (
  id TEXT PRIMARY KEY, revision INTEGER NOT NULL, body TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE channel_history (
  id TEXT NOT NULL, revision INTEGER NOT NULL, body TEXT NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY(id, revision)
);
CREATE TABLE catalogue (
  sequence INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, body TEXT NOT NULL, received_at INTEGER NOT NULL
);
CREATE TABLE advisories (
  id TEXT NOT NULL, revision INTEGER NOT NULL, sequence INTEGER NOT NULL REFERENCES catalogue(sequence),
  body TEXT NOT NULL, PRIMARY KEY(id, revision)
);
CREATE TABLE scans (
  id TEXT PRIMARY KEY, package TEXT NOT NULL, package_revision INTEGER NOT NULL,
  channel TEXT NOT NULL REFERENCES channels(id), plan TEXT NOT NULL,
  policy_revision INTEGER NOT NULL,
  catalog_sequence INTEGER NOT NULL, result TEXT NOT NULL, checked_at INTEGER NOT NULL,
  FOREIGN KEY(package,package_revision) REFERENCES packages(id,revision)
);
CREATE TABLE finding_rows (
  scan TEXT NOT NULL REFERENCES scans(id), id TEXT NOT NULL, body TEXT NOT NULL,
  PRIMARY KEY(scan,id)
);
CREATE TABLE decisions (
  scan TEXT NOT NULL, finding TEXT NOT NULL, decision TEXT NOT NULL,
  actor TEXT NOT NULL REFERENCES members(id), rationale TEXT NOT NULL, decided_at INTEGER NOT NULL,
  PRIMARY KEY(scan,finding),
  FOREIGN KEY(scan,finding) REFERENCES finding_rows(scan,id)
);
CREATE TABLE exceptions (
  id TEXT PRIMARY KEY, scan TEXT NOT NULL, finding TEXT NOT NULL,
  requested_by TEXT NOT NULL REFERENCES members(id), request_body TEXT NOT NULL,
  approved_by TEXT REFERENCES members(id), approved_at INTEGER, revoked_at INTEGER, revoke_reason TEXT,
  FOREIGN KEY(scan,finding) REFERENCES finding_rows(scan,id)
);
CREATE TABLE submissions (
  id TEXT PRIMARY KEY, actor TEXT NOT NULL REFERENCES members(id), request TEXT NOT NULL, result TEXT NOT NULL
);
CREATE TABLE campaigns (
  id TEXT PRIMARY KEY, channel TEXT NOT NULL REFERENCES channels(id),
  actor TEXT NOT NULL REFERENCES members(id), request TEXT NOT NULL, result TEXT NOT NULL
);
CREATE INDEX campaigns_by_channel ON campaigns(channel,id);
CREATE TABLE repairs (
  id TEXT PRIMARY KEY, scan TEXT NOT NULL, finding TEXT NOT NULL, opened_at INTEGER NOT NULL,
  opened_by TEXT NOT NULL REFERENCES members(id), resolution TEXT NOT NULL,
  candidate TEXT REFERENCES scans(id), proposed_at INTEGER,
  closed_by TEXT REFERENCES members(id), closed_at INTEGER, close_note TEXT,
  dropped_at INTEGER, drop_note TEXT,
  FOREIGN KEY(scan,finding) REFERENCES finding_rows(scan,id)
);
CREATE UNIQUE INDEX one_open_repair ON repairs(scan,finding) WHERE closed_at IS NULL AND dropped_at IS NULL;
CREATE INDEX repairs_by_scan ON repairs(scan);
CREATE TABLE releases (
  id TEXT PRIMARY KEY, scan TEXT NOT NULL REFERENCES scans(id), package TEXT NOT NULL,
  channel TEXT NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL UNIQUE,
  issued_by TEXT NOT NULL REFERENCES members(id), issued_at INTEGER NOT NULL,
  retired_at INTEGER, retired_reason TEXT
);
CREATE UNIQUE INDEX current_release ON releases(channel,package) WHERE retired_at IS NULL;
CREATE TABLE journal (
  number INTEGER PRIMARY KEY, prior TEXT NOT NULL, entry TEXT NOT NULL, digest TEXT NOT NULL UNIQUE
);
CREATE INDEX releases_by_package ON releases(channel,package,issued_at);
CREATE INDEX scans_by_channel ON scans(package, channel, checked_at);
CREATE INDEX exceptions_by_finding ON exceptions(scan,finding);
PRAGMA user_version=1;
"""


@dataclass(frozen=True)
class Actor:
    id: str
    role: str
    organization: str
    channel: str | None

    def require_scope(self, channel):
        need(self.channel is None or self.channel == channel, "scope", "账号不在对应发行渠道")

    def require_independent(self, organization):
        need(self.organization != organization, "independence", "经办必须由独立组织承担")


class Desk:
    def __init__(self, root):
        self.root = Path(root)
        info = self.root.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_mode & 0o077 == 0, "storage", "工作目录应为私有普通目录")
        path = self.root / "desk.sqlite"
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_mode & 0o077 == 0, "storage", "数据库应为私有普通文件")
        self.db = sqlite3.connect(path, isolation_level=None, timeout=8)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA journal_mode=WAL")
            need(self.scalar("PRAGMA user_version") == 1, "format", "审查库版本不受支持")
            self.name = self.scalar("SELECT name FROM desks")
            need(bool(self.name), "storage", "审查库没有初始化")
        except BaseException:
            self.db.close()
            raise

    @classmethod
    def create(cls, root, body, at):
        fields(body, ("desk", "admin", "organization"))
        name = identifier(body["desk"], "审查台")
        admin = identifier(body["admin"], "管理员")
        organization = identifier(body["organization"], "安全组织")
        integer(at, "初始化时刻")
        root = Path(root)
        root.mkdir(mode=0o700)
        path = root / "desk.sqlite"
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        connection = sqlite3.connect(path)
        try:
            connection.executescript("BEGIN IMMEDIATE;" + SCHEMA)
            connection.execute("INSERT INTO desks VALUES (?,?)", (name, at))
            connection.execute("INSERT INTO members VALUES (?,?,?,NULL,1,?)", (admin, organization, "security", at))
            connection.commit()
        finally:
            connection.close()
        return {"desk": name, "admin": admin}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    @contextlib.contextmanager
    def transaction(self, write):
        self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def rows(self, sql, *args):
        return [dict(row) for row in self.db.execute(sql, args)]

    def row(self, sql, *args):
        row = self.db.execute(sql, args).fetchone()
        return dict(row) if row is not None else None

    def find(self, sql, args, description):
        row = self.row(sql, *args)
        need(row is not None, "missing", f"没有登记{description}")
        return row

    def scalar(self, sql, *args):
        row = self.db.execute(sql, args).fetchone()
        return row[0] if row is not None else None

    def change(self, sql, *args):
        return self.db.execute(sql, args).rowcount

    def actor(self, raw, roles):
        id_value = identifier(raw, "经办")
        row = self.find("SELECT * FROM members WHERE id=?", (id_value,), "经办身份")
        need(row["enabled"] and row["role"] in roles, "permissions", "经办账号无权操作")
        return Actor(row["id"], row["role"], row["organization"], row["channel"])

    def event(self, actor, at, action, target, **details):
        prior = self.row("SELECT number,digest FROM journal ORDER BY number DESC LIMIT 1")
        number = prior["number"] + 1 if prior else 1
        prefix = prior["digest"] if prior else "0" * 64
        entry = {"at": at, "actor": actor.id, "action": action, "target": target, "details": details}
        body = encode(entry)
        stamp = hash_record({"n": number, "prior": prefix, "entry": entry})
        self.change("INSERT INTO journal VALUES (?,?,?,?)", number, prefix, body, stamp)
        return stamp


def add_member(desk, actor, at, body):
    fields(body, ("id", "organization", "role"), ("channel",))
    member = identifier(body["id"], "账号")
    org = identifier(body["organization"], "组织")
    role = choose(body["role"], ROLE_NAMES, "经办职责")
    channel = body.get("channel")
    if channel is not None:
        identifier(channel, "发行渠道")
        actor.require_scope(channel)
    else:
        need(actor.channel is None, "scope", "区域管理员不能设全局经办")
    need(not desk.scalar("SELECT 1 FROM members WHERE id=?", member), "duplicate", "账号已登记")
    desk.change("INSERT INTO members VALUES (?,?,?,?,1,?)", member, org, role, channel, at)
    desk.event(actor, at, "add-member", member, role=role, channel=channel)
    return {"id": member, "role": role}


def disable_member(desk, actor, at, body):
    fields(body, ("id",))
    member = identifier(body["id"], "账号")
    row = desk.find("SELECT * FROM members WHERE id=?", (member,), "经办身份")
    need(row["enabled"] and member != actor.id, "permissions", "无法停用自身或已停用账号")
    actor.require_scope(row["channel"])
    desk.change("UPDATE members SET enabled=0 WHERE id=?", member)
    desk.event(actor, at, "disable-member", member)
    return {"id": member, "enabled": False}
