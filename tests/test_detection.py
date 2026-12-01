import copy
import json
import tempfile
import unittest
from pathlib import Path

from screening.input import hash_text, read_json, Rejected
from screening.package import normalize
from tests.world import World


class Detection(unittest.TestCase):
    def setUp(self):
        self.w = World(self)

    def test_shared_manifest_yields_different_evidence_by_channel_and_plan(self):
        self.w.register(self.w.specimen(partner=True, clean=False))
        public = self.w.scan("open")
        switched = self.w.scan("switched", plan="embed")
        partner = self.w.scan("partner", channel="partner-review")
        self.assertEqual(
            {row["category"] for row in public["findings"]},
            {"component-advisory", "audience-exposure", "workbook-exposure"},
        )
        self.assertEqual(partner["findings"], [])
        self.assertEqual(partner["excluded_components"][0]["result"], "not-reachable")
        component = next(item for item in public["findings"] if item["category"] == "component-advisory")
        self.assertEqual(component["subject"], "sidecar-loader")
        trace = self.w.run("analyst", "trace-finding", {"scan": "open", "finding": component["id"]})
        self.assertEqual(trace["basis"]["trail"], ["web-player", "sidecar-loader"])
        self.assertEqual(trace["basis"]["notice"]["revision"], 1)
        self.assertNotIn("制作组", json.dumps(trace, ensure_ascii=False))
        # 切换字幕来源后，备用组件才被启用，结论与路径随之改变。
        fallback = next(item for item in switched["findings"] if item["category"] == "component-advisory")
        self.assertEqual(fallback["subject"], "legacy-reader")
        self.assertEqual(fallback["evidence"]["trail"], ["web-player", "legacy-reader"])
        self.assertNotEqual(public["variant_digest"], switched["variant_digest"])

    def test_exact_backport_does_not_cover_same_version_other_build(self):
        advisory = copy.deepcopy(self.w.case["feed"]["notices"][0])
        intended = self.w.specimen()
        loader = next(item for item in intended["components"] if item["id"] == "sidecar-loader")
        advisory["revision"] = 2
        advisory["backports"] = [{
            "version": loader["version"],
            "build": loader["build"],
            "reference": "fix-review",
        }]
        self.w.notice_update(advisory)
        first = self.w.register(intended)
        matched = self.w.scan("match")
        loader_row = next(item for item in matched["excluded_components"] if item["component"] == "sidecar-loader")
        self.assertEqual(loader_row["result"], "confirmed-backport")
        self.assertEqual(matched["findings"], [])
        revised = self.w.revision(first)
        target = next(item for item in revised["components"] if item["id"] == "sidecar-loader")
        target["build"] = hash_text("合成构建二")
        self.w.register(revised)
        mismatch = self.w.scan("mismatch", revision=2)
        altered = next(item for item in mismatch["findings"] if item["subject"] == "sidecar-loader")
        self.assertEqual(altered["evidence"]["version"], loader["version"])
        self.assertEqual(altered["evidence"]["build"], target["build"])

    def test_version_upper_bound_and_feature_change(self):
        first = self.w.register()
        old = self.w.scan("old")
        self.assertEqual(len(old["findings"]), 1)
        revised = self.w.revision(first)
        next(item for item in revised["components"] if item["id"] == "sidecar-loader")["features"] = []
        second = self.w.register(revised)
        new = self.w.scan("no-feature", revision=2)
        excluded = {(row["component"], row["result"]) for row in new["excluded_components"]}
        self.assertIn(("sidecar-loader", "feature-disabled"), excluded)
        compared = self.w.run("analyst", "compare-scans", {"prior": old["id"], "next": new["id"]})
        self.assertTrue(any(row["reason"] == "feature-disabled" for row in compared["changes"]))
        third = copy.deepcopy(revised)
        third.update(revision=3, parent=second["digest"])
        for item in third["components"]:
            if item["id"] == "sidecar-loader":
                item["features"] = ["timed-text"]
                item.update(self.w.case["fixed_component"])
        self.w.register(third)
        end = self.w.scan("end", revision=3)
        self.assertFalse(end["findings"])
        self.assertFalse([row for row in end["excluded_components"]
                          if row["result"] not in {"not-reachable"}])

    def test_malformed_bundle_does_not_create_package_or_journal_entry(self):
        base = self.w.specimen()
        original = self.w.desk.scalar("SELECT COUNT(*) FROM journal")
        variants = []
        loop = copy.deepcopy(base)
        next(item for item in loop["components"] if item["id"] == "sidecar-loader")["requirements"] = ["web-player"]
        variants.append((loop, "integrity"))
        missing = copy.deepcopy(base)
        next(item for item in missing["components"] if item["id"] == "web-player")["requirements"] = ["missing-module"]
        variants.append((missing, "integrity"))
        forged = copy.deepcopy(base)
        forged["assets"][0]["content"] = "修改后的同名素材"
        variants.append((forged, "integrity"))
        duplicate = copy.deepcopy(base)
        duplicate["assets"].append(duplicate["assets"][0])
        variants.append((duplicate, "duplicate"))
        badname = copy.deepcopy(base)
        badname["assets"][0]["name"] = "../unsafe.txt"
        variants.append((badname, "format"))
        unknown = copy.deepcopy(base)
        unknown["routes"][0]["profiles"][0]["settings"]["caption_source"] = "network"
        variants.append((unknown, "format"))
        incomplete = copy.deepcopy(base)
        incomplete["routes"][0]["allowed"].append({"name": "loose", "profiles": [
            {"profile": "sidecar-captions", "review": "reviewed"}]})
        incomplete["routes"][0]["allowed"][-1]["profiles"][0]["profile"] = "missing-profile"
        variants.append((incomplete, "integrity"))
        for data, error in variants:
            with self.subTest(error=error):
                self.w.rejects(error, "editor", "register-package", data)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM packages"), 0)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM journal"), original)

    def test_equivalent_inventory_order_replays_original_digest(self):
        original = self.w.specimen(partner=True)
        stored = self.w.register(original)
        reordered = copy.deepcopy(original)
        reordered["assets"].reverse()
        reordered["components"].reverse()
        reordered["routes"].reverse()
        for route in reordered["routes"]:
            route["assets"].reverse()
        replay = self.w.register(reordered)
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["digest"], stored["digest"])
        rejected = copy.deepcopy(original)
        rejected["routes"][0]["profiles"][0]["settings"]["remote_fetch"] = True
        self.w.rejects("conflict", "editor", "register-package", rejected)

    def test_feed_batch_failure_is_atomic_and_retries_keep_original(self):
        first = self.w.case["feed"]["notices"][0]
        good = {**self.w.case["later_notice"]}
        bad = {**first, "revision": 9}
        attempted = {"sequence": 2, "previous": self.w.feed["digest"], "notices": [good, bad]}
        self.w.rejects("conflict", "admin", "publish-feed", attempted)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM catalogue"), 1)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM advisories"), 1)
        attempted["notices"].pop()
        result = self.w.run("admin", "publish-feed", attempted)
        self.assertEqual(result["sequence"], 2)
        self.assertTrue(self.w.run("admin", "publish-feed", attempted)["replayed"])
        attempted["notices"][0]["title"] = "更改暂停公告的内容"
        self.w.rejects("conflict", "admin", "publish-feed", attempted)

    def test_foreign_channels_scope_and_audience_are_independent(self):
        self.w.run("admin", "add-member", {
            "id": "regional", "organization": "region", "role": "analyst", "channel": "public-web",
        })
        self.w.register(self.w.specimen(partner=True))
        self.w.scan("partner", channel="partner-review")
        self.w.rejects("scope", "regional", "show-scan", {"id": "partner"})
        self.w.rejects("scope", "regional", "package-surface", {
            "package": "winter-river", "revision": 1, "channel": "partner-review",
        })
        public = self.w.run("regional", "package-surface", {
            "package": "winter-river", "revision": 1, "channel": "public-web", "plan": "desktop",
        })
        self.assertEqual(public["files"][0]["name"], "captions/main.txt")
        self.assertEqual(public["settings"]["caption_source"], "sidecar")
        self.assertNotIn("directory", public)
        self.w.rejects("scope", "regional", "scan-package", {
            "id": "unlisted", "package": "winter-river", "revision": 1,
            "channel": "public-web", "plan": "not-a-plan",
        })

    def test_json_duplicate_fields_and_invalid_unicode(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "incoming.json"
            path.write_bytes(b'{"feeds":1,"feeds":2}')
            with self.assertRaises(Rejected) as caught:
                read_json(path)
            self.assertEqual(caught.exception.code, "duplicate")
            path.write_bytes(b'{"ratio":NaN}')
            with self.assertRaises(Rejected):
                read_json(path)
        bundle = self.w.specimen()
        bundle["show"] = "\ud800"
        with self.assertRaises(Rejected):
            normalize(bundle)

    def test_multi_channel_intake_baseline_conflict_does_not_write_anything(self):
        spec = {
            "id": "introduction",
            "package": self.w.specimen(partner=True),
            "catalogue_digest": self.w.feed["digest"],
            "plans": [
                {"id": "public-check", "channel": "public-web", "plan": "desktop", "policy": 1},
                {"id": "partner-check", "channel": "partner-review", "plan": "desktop", "policy": 2},
            ],
        }
        self.w.rejects("conflict", "editor", "submit-package", spec)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM scans"), 0)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM packages"), 0)
        spec["plans"][1]["policy"] = 1
        result = self.w.run("editor", "submit-package", spec)
        self.assertEqual(len(result["scans"]), 2)
        self.w.notice_update(self.w.case["later_notice"])
        replay = self.w.run("editor", "submit-package", spec)
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["catalogue_digest"], result["catalogue_digest"])
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM scans"), 2)
        spec["package"]["show"] = "不同节目"
        self.w.rejects("conflict", "editor", "submit-package", spec)

    def test_multi_channel_intake_can_cover_one_of_several_plans(self):
        spec = {
            "id": "partial",
            "package": self.w.specimen(partner=True),
            "catalogue_digest": self.w.feed["digest"],
            "plans": [
                {"id": "public-check", "channel": "public-web", "plan": "desktop", "policy": 1},
                {"id": "partner-check", "channel": "partner-review", "plan": "desktop", "policy": 1},
            ],
        }
        result = self.w.run("editor", "submit-package", spec)
        public = next(row for row in result["scans"] if row["channel"] == "public-web")
        self.assertEqual(public["plan"], "desktop")
        self.assertEqual(public["unknown"], ["embed-unverified"])
        incomplete = copy.deepcopy(spec)
        incomplete["id"] = "duplicate-channel"
        incomplete["plans"][1] = {"id": "other", "channel": "public-web", "plan": "embed", "policy": 1}
        self.w.rejects("scope", "editor", "submit-package", incomplete)
