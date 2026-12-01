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

    def test_shared_manifest_yields_different_evidence_by_channel(self):
        self.w.register(self.w.specimen(partner=True, clean=False))
        public = self.w.scan("open")
        partner = self.w.scan("partner", channel="partner-review")
        self.assertEqual(
            {row["category"] for row in public["findings"]},
            {"component-advisory", "audience-exposure", "workbook-exposure"},
        )
        self.assertEqual(partner["findings"], [])
        self.assertEqual(partner["excluded_components"][0]["result"], "not-reachable")
        component = next(item for item in public["findings"] if item["category"] == "component-advisory")
        trace = self.w.run("analyst", "trace-finding", {"scan": "open", "finding": component["id"]})
        self.assertEqual(trace["basis"]["trail"], ["web-player", "caption-runtime"])
        self.assertEqual(trace["basis"]["notice"]["revision"], 1)
        self.assertNotIn("制作组", json.dumps(trace, ensure_ascii=False))

    def test_exact_backport_does_not_cover_same_version_other_build(self):
        advisory = copy.deepcopy(self.w.case["feed"]["notices"][0])
        intended = self.w.specimen()
        instance = intended["components"][1]
        advisory["revision"] = 2
        advisory["backports"] = [{
            "version": instance["version"],
            "build": instance["build"],
            "reference": "fix-review",
        }]
        self.w.notice_update(advisory)
        first = self.w.register(intended)
        matched = self.w.scan("match")
        self.assertFalse(matched["findings"])
        self.assertEqual(matched["excluded_components"][0]["result"], "confirmed-backport")
        revised = self.w.revision(first)
        revised["components"][1]["build"] = hash_text("合成构建二")
        self.w.register(revised)
        mismatch = self.w.scan("mismatch", revision=2)
        self.assertEqual(len(mismatch["findings"]), 1)
        self.assertEqual(mismatch["findings"][0]["evidence"]["version"], instance["version"])
        self.assertEqual(mismatch["findings"][0]["evidence"]["build"], revised["components"][1]["build"])

    def test_version_upper_bound_and_feature_change(self):
        first = self.w.register()
        old = self.w.scan("old")
        self.assertEqual(len(old["findings"]), 1)
        revised = self.w.revision(first)
        revised["components"][1]["features"] = []
        second = self.w.register(revised)
        new = self.w.scan("no-feature", revision=2)
        self.assertEqual(new["excluded_components"][0]["result"], "feature-disabled")
        compared = self.w.run("analyst", "compare-scans", {"prior": old["id"], "next": new["id"]})
        self.assertEqual(compared["changes"][0]["reason"], "feature-disabled")
        third = copy.deepcopy(revised)
        third.update(revision=3, parent=second["digest"])
        third["components"][1]["features"] = ["timed-text"]
        third["components"][1].update(self.w.case["fixed_component"])
        self.w.register(third)
        end = self.w.scan("end", revision=3)
        self.assertFalse(end["findings"])
        self.assertFalse(end["excluded_components"])

    def test_malformed_bundle_does_not_create_package_or_journal_entry(self):
        base = self.w.specimen()
        original = self.w.desk.scalar("SELECT COUNT(*) FROM journal")
        variants = []
        loop = copy.deepcopy(base)
        loop["components"][1]["requirements"] = ["web-player"]
        variants.append((loop, "integrity"))
        missing = copy.deepcopy(base)
        missing["components"][0]["requirements"] = ["missing-module"]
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
        rejected["routes"][0]["remote_fetch"] = True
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
            "package": "winter-river", "revision": 1, "channel": "public-web",
        })
        self.assertEqual(public["files"][0]["name"], "captions/main.txt")
        self.assertNotIn("directory", public)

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
                {"id": "public-check", "channel": "public-web", "policy": 1},
                {"id": "partner-check", "channel": "partner-review", "policy": 2},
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
