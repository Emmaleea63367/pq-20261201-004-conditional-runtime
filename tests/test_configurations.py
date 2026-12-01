import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from screening.input import Rejected, encode, hash_record
from screening.release import verify
from tests.world import World


def issue(world, id_value, scan, *, plans=None, previous=None, **extra):
    record = dict(id=id_value, package=scan["package"], revision=scan["revision"],
                  channel=scan["channel"], plans=plans or [scan["plan"]], previous=previous)
    record.update(extra)
    return world.run("publisher", "issue-release", record)


class Configurations(unittest.TestCase):
    def setUp(self):
        self.w = World(self)

    def _fixed_specimen(self):
        """默认字幕来源已升级、且只带公开素材的清单。"""
        body = self.w.specimen()
        for item in body["components"]:
            if item["id"] == "sidecar-loader":
                item.update(self.w.case["fixed_component"])
        return body

    def _known_scans(self):
        self.w.register(self._fixed_specimen())
        return {
            "desktop": self.w.scan("desktop", plan="desktop"),
            "embed": self.w.scan("embed", plan="embed"),
            "metadata-toggle": self.w.scan("metadata-toggle", plan="metadata-toggle"),
            "embed-unverified": self.w.scan("embed-unverified", plan="embed-unverified"),
        }

    def test_switching_captions_enables_the_standby_component(self):
        scans = self._known_scans()
        self.assertEqual(scans["desktop"]["findings"], [])
        switched = {item["subject"]: item["evidence"]["trail"]
                    for item in scans["embed"]["findings"] if item["category"] == "component-advisory"}
        self.assertEqual(switched, {"legacy-reader": ["web-player", "legacy-reader"]})
        self.assertNotIn("sidecar-loader", switched)
        self.assertNotIn("caption-runtime", switched)

    def test_metadata_toggle_changes_the_reading_path(self):
        scans = self._known_scans()
        subjects = {item["subject"]: item for item in scans["metadata-toggle"]["findings"]
                    if item["category"] == "component-advisory"}
        self.assertIn("metadata-reader", subjects)
        self.assertEqual(subjects["metadata-reader"]["evidence"]["trail"],
                         ["web-player", "metadata-reader"])
        self.assertEqual(scans["metadata-toggle"]["settings"]["metadata_source"], "embedded")
        self.assertNotIn("metadata-reader",
                         {item["subject"] for item in scans["desktop"]["findings"]})

    def test_scan_lists_unknown_configurations_without_calling_them_closed(self):
        scans = self._known_scans()
        listed = {item["plan"]: item for item in scans["desktop"]["variants"]}
        self.assertEqual(sorted(listed), ["desktop", "embed", "embed-unverified", "metadata-toggle"])
        self.assertTrue(listed["desktop"]["complete"])
        self.assertFalse(listed["embed-unverified"]["complete"])
        self.assertEqual(listed["embed-unverified"]["reviews"], {"embedded-captions": "provisional"})
        # 未复核配置即使本次扫描未命中任何问题，也不能作为已放行路径。
        self.assertFalse(self.w.run("publisher", "release-status",
                                    {"scan": "embed-unverified"})["eligible"])

    def test_partial_release_is_allowed_and_declares_unknown_scope(self):
        scans = self._known_scans()
        issued = issue(self.w, "desktop-only", scans["desktop"])
        self.assertEqual(issued["plans"], ["desktop"])
        self.assertEqual(sorted(issued["unknown_plans"]),
                         ["embed", "embed-unverified", "metadata-toggle"])
        envelope = self.w.run("publisher", "export-release", {"id": "desktop-only"})
        transfer = verify(envelope, expected=issued["digest"], channel="public-web", plans=["desktop"])
        self.assertEqual(transfer["plans"], ["desktop"])
        self.assertEqual(sorted(transfer["unknown_plans"]),
                         ["embed", "embed-unverified", "metadata-toggle"])

    def test_receiver_rejects_a_scope_wider_or_narrower_than_declared(self):
        scans = self._known_scans()
        issued = issue(self.w, "desktop-only", scans["desktop"])
        envelope = self.w.run("publisher", "export-release", {"id": "desktop-only"})
        with self.assertRaises(Rejected) as wide:
            verify(envelope, expected=issued["digest"], plans=["desktop", "embed"])
        self.assertEqual(wide.exception.code, "scope")
        with self.assertRaises(Rejected) as narrow:
            verify(envelope, expected=issued["digest"], plans=["embed"])
        self.assertEqual(narrow.exception.code, "scope")
        tampered = copy.deepcopy(envelope)
        tampered["release"]["unknown_plans"] = ["embed"]
        tampered["digest"] = hash_record(tampered["release"])
        with self.assertRaises(Rejected) as broken:
            verify(tampered, expected=issued["digest"])
        self.assertEqual(broken.exception.code, "integrity")

    def test_release_cannot_merge_a_blocked_or_unverified_configuration(self):
        scans = self._known_scans()
        self.w.rejects("blocked", "publisher", "issue-release", {
            "id": "too-wide", "package": "winter-river", "revision": 1, "channel": "public-web",
            "plans": ["desktop", "embed"], "previous": None,
        })
        self.w.rejects("blocked", "publisher", "issue-release", {
            "id": "unverified", "package": "winter-river", "revision": 1, "channel": "public-web",
            "plans": ["embed-unverified"], "previous": None,
        })
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM releases"), 0)

    def test_switching_configuration_cannot_close_a_finding(self):
        initial = self.w.register()
        desktop = self.w.scan("desktop", plan="desktop")
        finding = next(item for item in desktop["findings"] if item["category"] == "component-advisory")
        self.w.run("analyst", "open-repair", {
            "id": "one", "scan": "desktop", "finding": finding["id"],
            "kind": "disable-setting", "note": "改走备用配置",
        })
        fixed = self.w.revision(initial, fixed=True)
        self.w.register(fixed)
        self.w.scan("switched", revision=2, plan="embed")
        self.w.rejects("scope", "editor", "submit-repair", {"id": "one", "candidate": "switched"})

    def test_fallback_only_component_marks_release_indeterminate(self):
        scans = self._known_scans()
        issued = issue(self.w, "desktop-only", scans["desktop"])
        self.w.at += 1
        # 新公告只命中内嵌字幕备用组件；该路径在发行件中没有被放行，状态仍是未知。
        notice = copy.deepcopy(self.w.case["feed"]["notices"][0])
        notice.update(id="sandbox-fallback-only", revision=1, product="viewport-embed",
                      ranges=[{"start": "1.0.0", "end": "3.0.0"}])
        self.w.notice_update(notice)
        preview = self.w.run("admin", "preview-withdrawal", {
            "channel": "public-web", "advisory": "sandbox-fallback-only",
        })
        target = preview["targets"][0]
        self.assertEqual(target["id"], issued["id"])
        self.assertEqual(target["status"], "indeterminate")
        self.assertEqual(target["affected_plans"], [])
        self.assertIn("embed", target["unknown_affected_plans"])

    def test_later_policy_revision_does_not_expand_an_issued_release(self):
        scans = self._known_scans()
        issued = issue(self.w, "desktop-only", scans["desktop"])
        self.w.at += 1
        expanded = {**self.w.case["policies"][0], "revision": 2,
                    "settings": {**self.w.case["policies"][0]["settings"],
                                 "caption_source": "embedded", "metadata_source": "embedded"}}
        self.w.run("admin", "install-policy", expanded)
        checked = self.w.run("publisher", "check-release", {"id": issued["id"]})
        self.assertEqual(checked["plans"], ["desktop"])
        self.assertEqual(sorted(checked["unknown_plans"]),
                         ["embed", "embed-unverified", "metadata-toggle"])
        # 策略允许更多设置后，旧发布件仍需重新审查才能放行新增配置。
        self.w.rejects("blocked", "publisher", "export-release", {"id": issued["id"]})
        self.w.rejects("blocked", "publisher", "issue-release", {
            "id": "widen", "package": "winter-river", "revision": 1, "channel": "public-web",
            "plans": ["desktop", "embed"], "previous": issued["digest"],
        })

    def test_scan_id_cannot_be_rebound_to_another_configuration(self):
        self.w.register()
        first = self.w.scan("desktop", plan="desktop")
        second = self.w.scan("embed", plan="embed")
        self.assertNotEqual(first["variant_digest"], second["variant_digest"])
        self.assertNotEqual(first["findings"], second["findings"])
        self.w.rejects("conflict", "analyst", "scan-package", {
            "id": "desktop", "package": "winter-river", "revision": 1,
            "channel": "public-web", "plan": "embed",
        })
        self.w.rejects("scope", "analyst", "scan-package", {
            "id": "reuse", "package": "winter-river", "revision": 1,
            "channel": "public-web", "plan": "not-listed",
        })

    def test_local_receiver_checks_scope_through_the_cli(self):
        scans = self._known_scans()
        issued = issue(self.w, "desktop-only", scans["desktop"])
        envelope = self.w.run("publisher", "export-release", {"id": "desktop-only"})
        context = Path(self.w.temp.name)
        received = context / "received.json"
        received.write_text(encode(envelope), encoding="utf-8")
        accepted = context / "accepted.json"
        body = context / "expect.json"
        body.write_text(encode({"envelope": envelope, "expected": issued["digest"],
                                "channel": "public-web", "plans": ["desktop"]}), encoding="utf-8")
        command = [sys.executable, "-B", "-m", "screening", "verify-release",
                   "--input", str(body), "--output", str(accepted)]
        done = subprocess.run(command, capture_output=True, text=True, check=True, timeout=8)
        self.assertEqual(done.stdout, "")
        result = json.loads(accepted.read_text(encoding="utf-8"))
        self.assertEqual(result["plans"], ["desktop"])
        self.assertEqual(result["files"], ["captions/main.txt"])
        self.assertEqual(os.stat(accepted).st_mode & 0o777, 0o600)
        body.write_text(encode({"envelope": envelope, "expected": issued["digest"],
                                "channel": "public-web",
                                "plans": ["desktop", "embed"]}), encoding="utf-8")
        refused = subprocess.run([sys.executable, "-B", "-m", "screening", "verify-release",
                                  "--input", str(body)], capture_output=True, text=True, timeout=8)
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(json.loads(refused.stderr)["error"], "scope")

    def test_release_basis_exposes_the_published_scope(self):
        scans = self._known_scans()
        issued = issue(self.w, "desktop-only", scans["desktop"])
        basis = self.w.run("auditor", "release-basis",
                           {"id": "desktop-only", "digest": issued["digest"]})
        self.assertEqual([row["plan"] for row in basis["plans"]], ["desktop"])
        self.assertEqual(sorted(basis["unknown_plans"]),
                         ["embed", "embed-unverified", "metadata-toggle"])
        self.assertEqual(basis["transfer"]["plans"], ["desktop"])

    def test_configuration_settings_must_be_explicit(self):
        body = self.w.specimen()
        body["routes"][0]["profiles"][0]["settings"] = {"caption_source": "sidecar"}
        # 仅声明一项切换是允许的，其余按明确默认处理。
        first = self.w.register(body)
        self.assertEqual(first["revision"], 1)
        missing = copy.deepcopy(body)
        missing.update(revision=2, parent=first["digest"])
        missing["routes"][0]["profiles"][0]["settings"] = {}
        self.w.rejects("format", "editor", "register-package", missing)
        invalid = copy.deepcopy(body)
        invalid["routes"][0]["profiles"][0]["settings"] = {"caption_source": "stream"}
        self.w.rejects("format", "editor", "register-package", invalid)
        conditional = copy.deepcopy(body)
        conditional["components"].append({
            "id": "conditional-helper", "product": "paper-player", "version": "1.0.0",
            "build": hash_record({"b": 1}), "role": "support", "requirements": [],
            "features": [], "activation": "conditional", "conditions": {},
        })
        self.w.rejects("format", "editor", "register-package", conditional)
        widening = copy.deepcopy(body)
        widening["routes"][0]["allowed"].append({
            "name": "unsupported", "profiles": [{"profile": "sidecar-captions", "review": "reviewed"}],
        })
        widening["routes"][0]["allowed"][-1]["profiles"][0]["profile"] = "absent"
        self.w.rejects("integrity", "editor", "register-package", widening)

    def test_config_specific_findings_are_traced_to_their_own_settings(self):
        scans = self._known_scans()
        finding = next(item for item in scans["metadata-toggle"]["findings"]
                       if item["category"] == "component-advisory")
        trace = self.w.run("analyst", "trace-finding",
                           {"scan": "metadata-toggle", "finding": finding["id"]})
        self.assertEqual(trace["plan"], "metadata-toggle")
        self.assertEqual(trace["settings"]["metadata_source"], "embedded")
        self.assertEqual(trace["basis"]["trail"], ["web-player", "metadata-reader"])
        surface = self.w.run("analyst", "package-surface", {
            "package": "winter-river", "revision": 1, "channel": "public-web",
            "plan": "metadata-toggle",
        })
        self.assertIn("metadata-reader",
                      {row["id"] for row in surface["components_by_product"]["caption-sandbox"]})
        self.assertTrue(surface["complete"])
        self.assertEqual(len(surface["variants"]), 4)

    def test_comparison_is_scoped_to_a_single_configuration(self):
        self.w.register()
        first = self.w.scan("desktop", plan="desktop")
        second = self.w.scan("switched", plan="embed")
        compared = self.w.run("analyst", "compare-scans", {"prior": first["id"], "next": second["id"]})
        self.assertFalse(compared["same_plan"])
        self.assertFalse(compared["same_settings"])
        self.assertTrue(all(row["plan"] for row in compared["changes"]))

    def test_conditional_component_in_an_undeclared_configuration_is_not_reached(self):
        body = self.w.specimen()
        for item in body["components"]:
            if item["id"] == "legacy-reader":
                item["activation"] = "conditional"
                item["conditions"] = {"caption_source": "embedded", "metadata_source": "embedded"}
        self.w.register(body)
        embed = self.w.scan("embed", plan="embed")
        legacy = next(item for item in embed["excluded_components"] if item["component"] == "legacy-reader")
        self.assertEqual(legacy["result"], "not-reachable")
        combined = self.w.scan("combined", plan="metadata-toggle")
        self.assertIn("legacy-reader", {row["component"] for row in combined["excluded_components"]})

    def test_backport_does_not_extend_to_another_configuration(self):
        self.w.register()
        scan = self.w.scan("desktop", plan="desktop")
        self.assertEqual({item["subject"] for item in scan["findings"]
                          if item["category"] == "component-advisory"}, {"sidecar-loader"})
        switched = self.w.scan("embed", plan="embed")
        self.assertEqual({item["subject"] for item in switched["findings"]
                          if item["category"] == "component-advisory"}, {"legacy-reader"})
