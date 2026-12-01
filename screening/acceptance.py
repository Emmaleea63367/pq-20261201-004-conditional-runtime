"""从全新的审查台演练漏洞检测、修复、发行与停发。"""

import argparse
import copy
import tempfile
from pathlib import Path

from .audit import verify_segment
from .cli import operation
from .input import encode, need, read_json
from .release import verify
from .state import Desk


DEFAULT_CASE = Path(__file__).resolve().parent.parent / "fixtures" / "winter-river.json"


def _ids(scan):
    return {item["category"]: item for item in scan["findings"]}


def exercise(root, case):
    at = 1000
    Desk.create(root, case["desk"], at)
    with Desk(root) as desk:
        def call(user, command, data=None, *, delta=0):
            return operation(desk, user, command, data or {}, at + delta)

        for member in case["members"]:
            call("admin", "add-member", member)
        for rule in case["policies"]:
            call("admin", "install-policy", rule)
        feed = call("admin", "publish-feed", case["feed"])
        need(feed["sequence"] == 1, "acceptance", "合成公告没有登记成功")

        incoming = case["package"]
        first = call("editor", "submit-package", {
            "id": "first-submission",
            "catalogue_digest": feed["digest"],
            "package": incoming,
            "plans": [
                {"id": "public-first", "channel": "public-web", "policy": 1},
                {"id": "partner-first", "channel": "partner-review", "policy": 1},
            ],
        })
        public = call("analyst", "show-scan", {"id": "public-first"})
        partner = call("analyst", "show-scan", {"id": "partner-first"})
        findings = _ids(public)
        need(set(findings) == {"component-advisory", "audience-exposure", "workbook-exposure"},
             "acceptance", "公开渠道没有查到合成组件公告和制作素材越界")
        need(not partner["findings"],
             "acceptance", "合作预审渠道没有独立评估自己的组件和受众")
        blocked = call("publisher", "release-status", {"scan": "public-first"})
        need(not blocked["eligible"] and len(blocked["blocking"]) == 3,
             "acceptance", "公开渠道有未处理问题仍可发行")

        clear_partner = call("publisher", "issue-release", {
            "id": "partner-copy",
            "scan": "partner-first",
            "previous": None,
        })
        partner_copy = call("publisher", "export-release", {"id": "partner-copy"})
        need(verify(partner_copy, expected=clear_partner["digest"], channel="partner-review")["files"]
             == ["captions/main.txt", "production/worksheet.txt"],
             "acceptance", "合作预审发布件没有按本渠道选择内容")

        problem = findings["component-advisory"]["id"]
        trace = call("analyst", "trace-finding", {"scan": "public-first", "finding": problem})
        need(trace["basis"]["trail"] == ["web-player", "caption-runtime"],
             "acceptance", "漏洞证据没有保留实际可达依赖路径")
        call("analyst", "open-repair", {
            "id": "replace-reader",
            "scan": "public-first",
            "finding": problem,
            "kind": "upgrade",
            "note": "按维护公告升级公开渠道的字幕组件",
        })
        fixed = copy.deepcopy(incoming)
        fixed["revision"] = 2
        fixed["parent"] = first["package_digest"]
        for module in fixed["components"]:
            if module["id"] == "caption-runtime":
                module.update(case["fixed_component"])
        for route in fixed["routes"]:
            if route["channel"] == "public-web":
                route["assets"] = ["captions/main.txt"]
        preview = call("editor", "inspect-candidate", {
            "before": {"package": incoming["id"], "revision": 1, "digest": first["package_digest"]},
            "candidate": fixed,
        })
        public_diff = next(row for row in preview["comparison"] if row["channel"] == "public-web")
        need(len(public_diff["removed_findings"]) == 3 and not public_diff["candidate_blockers"],
             "acceptance", "候选内容和漏洞变化计算错误")
        candidate = call("editor", "register-package", fixed, delta=1)
        need(candidate["digest"] == preview["candidate"], "acceptance", "真实来件与预检不一致")
        call("analyst", "scan-package", {
            "id": "public-fixed",
            "package": fixed["id"],
            "revision": 2,
            "channel": "public-web",
        }, delta=2)
        call("editor", "submit-repair", {"id": "replace-reader", "candidate": "public-fixed"}, delta=3)
        closure = call("analyst", "confirm-repair", {
            "id": "replace-reader",
            "candidate": "public-fixed",
            "digest": candidate["digest"],
            "note": "已按原公告范围和新版清单核实组件升级",
        }, delta=4)
        need(closure["closed"] and closure["evidence"] == "version-outside-range",
             "acceptance", "没有据独立扫描收口修复单")

        public_release = call("publisher", "issue-release", {
            "id": "public-copy",
            "scan": "public-fixed",
            "previous": None,
        }, delta=5)
        envelope = call("publisher", "export-release", {"id": "public-copy"}, delta=5)
        transfer = verify(envelope, expected=public_release["digest"], channel="public-web")
        need(transfer["files"] == ["captions/main.txt"], "acceptance", "公开件混入其他内容")
        call("admin", "publish-feed", {
            "sequence": 2,
            "previous": feed["digest"],
            "notices": [case["later_notice"]],
        }, delta=6)
        withdrawal = call("admin", "preview-withdrawal", {
            "channel": "public-web",
            "advisory": case["later_notice"]["id"],
        }, delta=6)
        need([row["id"] for row in withdrawal["targets"]] == ["public-copy"],
             "acceptance", "后续公告不能定位实际受影响的公开件")
        withdrawn = call("admin", "withdraw-affected", {
            "id": "stop-public",
            "channel": "public-web",
            "advisory": case["later_notice"]["id"],
            "expected": withdrawal["evidence"],
            "reason": "后续公告确认该版本字幕组件也受影响",
        }, delta=7)
        status = call("publisher", "check-release", {"id": "public-copy"}, delta=7)
        need(not status["active"] and withdrawn["targets"][0]["id"] == "public-copy",
             "acceptance", "已停发的公开件仍可交付")
        audit = call("admin", "audit-segment", {"limit": 100}, delta=7)
        inspection = call("admin", "reconcile", {}, delta=7)
        need(verify_segment(audit["segment"]) == inspection["journal"] and inspection["valid"],
             "acceptance", "从发布件回查审查与审计记录失败")
        return {
            "initial_public_blockers": len(blocked["blocking"]),
            "separate_partner_release": clear_partner["id"],
            "verified_public_files": transfer["files"],
            "withdrawn": status["id"],
            "audit_entries": inspection["journal"]["number"],
        }


def main():
    parser = argparse.ArgumentParser(description="本地演练发现、修复和停发")
    parser.add_argument("--case", type=Path, default=DEFAULT_CASE)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="review-desk-") as workspace:
        print(encode(exercise(Path(workspace) / "desk", read_json(args.case))))


if __name__ == "__main__":
    main()
