"""从全新的审查台演练按配置变体的漏洞检测、修复、部分发行与停发。"""

import argparse
import copy
import tempfile
from pathlib import Path

from .audit import verify_segment
from .cli import operation
from .input import Rejected, encode, need, read_json
from .release import verify
from .state import Desk


DEFAULT_CASE = Path(__file__).resolve().parent.parent / "fixtures" / "winter-river.json"


def _by_category(scan):
    return {(item["category"], item["subject"]): item for item in scan["findings"]}


def exercise(root, case):
    at = 1000
    Desk.create(root, case["desk"], at)
    with Desk(root) as desk:
        def call(user, command, data=None, *, delta=0):
            return operation(desk, user, command, data or {}, at + delta)

        def refused(command, user, data, delta=0):
            try:
                if command == "verify-release":
                    verify(data["envelope"], expected=data["expected"],
                           channel=data.get("channel"), plans=data.get("plans"))
                elif command == "issue-release":
                    call(user, command, data, delta=delta)
                else:
                    call(user, command, data, delta=delta)
            except Rejected:
                return True
            return False

        for member in case["members"]:
            call("admin", "add-member", member)
        for rule in case["policies"]:
            call("admin", "install-policy", rule)
        feed = call("admin", "publish-feed", case["feed"])
        need(feed["sequence"] == 1, "acceptance", "合成公告没有登记成功")

        incoming = case["package"]
        complete_source = copy.deepcopy(incoming)
        for module in complete_source["components"]:
            if module["id"] in {"caption-runtime", "metadata-reader"}:
                module.update({"version": "2.1.1", "build": case["later_fixed_builds"][module["id"]]})
        first = call("editor", "submit-package", {
            "id": "first-submission",
            "catalogue_digest": feed["digest"],
            "package": incoming,
            "plans": [
                {"id": "public-desktop", "channel": "public-web", "plan": "desktop", "policy": 1},
                {"id": "public-embed", "channel": "public-web", "plan": "embed", "policy": 1},
                {"id": "partner-desktop", "channel": "partner-review", "plan": "desktop", "policy": 1},
            ],
        })
        desktop = call("analyst", "show-scan", {"id": "public-desktop"})
        embed = call("analyst", "show-scan", {"id": "public-embed"})
        partner = call("analyst", "show-scan", {"id": "partner-desktop"})

        # 同一清单在同一渠道的两个配置下可达不同组件，各自得出独立结论。
        need({key[0] for key in _by_category(desktop)} ==
             {"component-advisory", "audience-exposure", "workbook-exposure"},
             "acceptance", "默认字幕来源没有查到合成组件公告和制作素材越界")
        need(_by_category(desktop)[("component-advisory", "sidecar-loader")]["evidence"]["trail"]
             == ["web-player", "sidecar-loader"], "acceptance", "默认配置的可达路径记录错误")
        need(_by_category(embed)[("component-advisory", "legacy-reader")]["evidence"]["trail"]
             == ["web-player", "legacy-reader"], "acceptance", "切换字幕来源后没有按备用路径判定")
        need(not partner["findings"], "acceptance", "合作预审渠道没有独立评估自己的组件和受众")
        need({item["plan"] for item in desktop["variants"]} ==
             {"desktop", "embed", "metadata-toggle", "embed-unverified"},
             "acceptance", "扫描没有列出渠道内全部配置组合")
        need([item["plan"] for item in desktop["variants"] if not item["complete"]]
             == ["embed-unverified"], "acceptance", "未复核配置没有被标为未知")

        blocked = call("publisher", "release-status", {"scan": "public-desktop"})
        need(not blocked["eligible"] and len(blocked["blocking"]) == 3,
             "acceptance", "公开渠道有未处理问题仍可发行")

        clear_partner = call("publisher", "issue-release", {
            "id": "partner-copy",
            "package": incoming["id"],
            "revision": 1,
            "channel": "partner-review",
            "plans": ["desktop"],
            "previous": None,
        })
        partner_copy = call("publisher", "export-release", {"id": "partner-copy"})
        transferred = verify(partner_copy, expected=clear_partner["digest"], channel="partner-review",
                             plans=["desktop"])
        need(transferred["files"] == ["captions/main.txt", "production/worksheet.txt"],
             "acceptance", "合作预审发布件没有按本渠道选择内容")
        need(refused("verify-release", "admin", {
            "envelope": partner_copy, "expected": clear_partner["digest"], "plans": ["embed"],
        }), "acceptance", "核对程序没有发现配置范围被扩大")

        problem = _by_category(desktop)[("component-advisory", "sidecar-loader")]
        trace = call("analyst", "trace-finding", {"scan": "public-desktop", "finding": problem["id"]})
        need(trace["basis"]["trail"] == ["web-player", "sidecar-loader"],
             "acceptance", "漏洞证据没有保留实际可达依赖路径")
        call("analyst", "open-repair", {
            "id": "replace-reader",
            "scan": "public-desktop",
            "finding": problem["id"],
            "kind": "upgrade",
            "note": "按维护公告升级默认配置使用的字幕组件",
        })
        fixed = copy.deepcopy(incoming)
        fixed["revision"] = 2
        fixed["parent"] = first["package_digest"]
        for module in fixed["components"]:
            if module["id"] == "sidecar-loader":
                module.update(case["fixed_component"])
            if module["id"] == "legacy-reader":
                module.update(case["fixed_embedded"])
        for route in fixed["routes"]:
            if route["channel"] == "public-web":
                route["assets"] = ["captions/main.txt"]
        preview = call("editor", "inspect-candidate", {
            "before": {"package": incoming["id"], "revision": 1, "digest": first["package_digest"]},
            "candidate": fixed,
        })
        desktop_diff = next(row for row in preview["comparison"]
                            if row["plan"] == "desktop" and row["channel"] == "public-web")
        embed_diff = next(row for row in preview["comparison"]
                          if row["plan"] == "embed" and row["channel"] == "public-web")
        need(len(desktop_diff["removed_findings"]) == 3 and not desktop_diff["candidate_blockers"],
             "acceptance", "候选内容和默认配置的漏洞变化计算错误")
        need(len(embed_diff["removed_findings"]) == 3 and not embed_diff["candidate_blockers"],
             "acceptance", "切换字幕来源后的配置变化没有单独计算")
        need(preview["unverified_variants"] == ["embed-unverified"],
             "acceptance", "候选预检没有指出仍缺复核的配置")

        candidate = call("editor", "register-package", fixed, delta=1)
        need(candidate["digest"] == preview["candidate"], "acceptance", "真实来件与预检不一致")
        for plan_name, scan_id in (("desktop", "public-fixed"), ("embed", "public-fixed-embed"),
                                   ("embed-unverified", "public-fixed-unverified")):
            call("analyst", "scan-package", {
                "id": scan_id,
                "package": fixed["id"],
                "revision": 2,
                "channel": "public-web",
                "plan": plan_name,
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

        # 修复后仍不可放行未复核的配置：证据不足的路径保持未知，不能当作关闭。
        weak = call("publisher", "release-status", {"scan": "public-fixed-unverified"}, delta=4)
        need(not weak["eligible"] and "plan-unverified" in weak["stale_reasons"],
             "acceptance", "复核不足的配置被当成可发行")
        need(refused("issue-release", "publisher", {
            "id": "too-wide", "package": fixed["id"], "revision": 2, "channel": "public-web",
            "plans": ["desktop", "embed-unverified"], "previous": None,
        }, delta=4), "acceptance", "发行件把未复核配置一并放行")

        public_release = call("publisher", "issue-release", {
            "id": "public-copy",
            "package": fixed["id"],
            "revision": 2,
            "channel": "public-web",
            "plans": ["desktop"],
            "previous": None,
        }, delta=5)
        envelope = call("publisher", "export-release", {"id": "public-copy"}, delta=5)
        transfer = verify(envelope, expected=public_release["digest"], channel="public-web",
                          plans=["desktop"])
        need(transfer["files"] == ["captions/main.txt"], "acceptance", "公开件混入其他内容")
        need(set(transfer["unknown_plans"]) == {"embed", "metadata-toggle", "embed-unverified"},
             "acceptance", "发布件没有如实声明未放行的配置")
        checked = call("publisher", "check-release", {"id": "public-copy"}, delta=5)
        need(checked["plans"] == ["desktop"] and not checked["active"] is False,
             "acceptance", "发布件当前放行范围不符")

        # 后续公告只影响被放行配置实际启用的组件。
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
        need(withdrawal["targets"][0]["affected_plans"] == ["desktop"],
             "acceptance", "停发范围没有限定在受影响的配置组合")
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

        # 补齐配置证据后重新独立发布：同一节目可再次放行已复核配置。
        call("admin", "install-policy", {**case["policies"][0], "revision": 2}, delta=8)
        complete = copy.deepcopy(fixed)
        complete["revision"] = 3
        complete["parent"] = candidate["digest"]
        for module in complete["components"]:
            if module["id"] in {"caption-runtime", "metadata-reader", "sidecar-loader"}:
                module.update({"version": "2.1.1", "build": case["later_fixed_builds"][module["id"]]})
        complete_bundle = call("editor", "register-package", complete, delta=8)
        call("analyst", "scan-package", {
            "id": "public-complete-desktop",
            "package": complete["id"],
            "revision": 3,
            "channel": "public-web",
            "plan": "desktop",
        }, delta=8)
        again = call("publisher", "issue-release", {
            "id": "public-copy-again",
            "package": complete_bundle["id"],
            "revision": 3,
            "channel": "public-web",
            "plans": ["desktop"],
            "previous": None,
        }, delta=9)
        recheck = call("publisher", "check-release", {"id": "public-copy-again"}, delta=9)
        need(again["id"] == "public-copy-again" and recheck["active"],
             "acceptance", "补齐依据后不能重新独立发布")

        audit = call("admin", "audit-segment", {"limit": 100}, delta=9)
        inspection = call("admin", "reconcile", {}, delta=9)
        need(verify_segment(audit["segment"]) == inspection["journal"] and inspection["valid"],
             "acceptance", "从发布件回查审查与审计记录失败")
        return {
            "initial_public_blockers": len(blocked["blocking"]),
            "separate_partner_release": clear_partner["id"],
            "verified_public_files": transfer["files"],
            "released_plans": transfer["plans"],
            "unknown_plans": transfer["unknown_plans"],
            "withdrawn": status["id"],
            "republished": again["id"],
            "audit_entries": inspection["journal"]["number"],
        }


def main():
    parser = argparse.ArgumentParser(description="本地演练发现、修复、按配置发行和停发")
    parser.add_argument("--case", type=Path, default=DEFAULT_CASE)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="review-desk-") as workspace:
        print(encode(exercise(Path(workspace) / "desk", read_json(args.case))))


if __name__ == "__main__":
    main()
