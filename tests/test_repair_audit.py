import copy
import json
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path

from screening.acceptance import DEFAULT_CASE, exercise
from screening.audit import verify_segment
from screening.input import Rejected, encode, hash_text
from tests.world import World


class RepairAndAudit(unittest.TestCase):
    def setUp(self):
        self.w = World(self)

    def _open(self, scan, kind="upgrade", id_value="one"):
        finding = scan["findings"][0]
        return self.w.run("analyst", "open-repair", {
            "id": id_value, "scan": scan["id"], "finding": finding["id"],
            "kind": kind, "note": "处理对应的合成安全发现",
        })

    def test_feature_disabled_is_not_evidence_of_version_upgrade(self):
        initial = self.w.register()
        old = self.w.scan("old")
        self._open(old)
        revised = self.w.revision(initial)
        revised["components"][1]["features"] = []
        self.w.register(revised)
        new = self.w.scan("new", revision=2)
        self.assertEqual(new["findings"], [])
        self.w.rejects("repair", "editor", "submit-repair", {"id": "one", "candidate": "new"})
        self.assertEqual(self.w.run("analyst", "repair", {"id": "one"})["state"], "open")
        self.w.run("analyst", "drop-repair", {"id": "one", "reason": "实际修复措施已调整"})
        self._open(old, "disable-feature", "two")
        self.w.run("editor", "submit-repair", {"id": "two", "candidate": "new"})
        since = self.w.run("analyst", "repairs", {"channel": "public-web", "state": "candidate-submitted"})
        self.assertEqual([item["id"] for item in since["items"]], ["two"])

    def test_repairs_cannot_close_with_prior_catalogue(self):
        initial = self.w.register()
        old = self.w.scan("old")
        self._open(old)
        fixed = self.w.revision(initial, fixed=True)
        found = self.w.register(fixed)
        self.w.at += 1
        self.w.scan("new", revision=2)
        proposed = {"id": "one", "candidate": "new"}
        self.w.run("editor", "submit-repair", proposed)
        self.assertTrue(self.w.run("editor", "submit-repair", proposed)["replayed"])
        self.w.notice_update(self.w.case["later_notice"])
        change = {**proposed, "digest": found["digest"], "note": "实际升级已经处理"}
        self.w.rejects("stale", "analyst", "confirm-repair", change)
        current = self.w.scan("later", revision=2)
        self.assertEqual(len(current["findings"]), 1)
        self.w.rejects("repair", "editor", "submit-repair", {"id": "one", "candidate": "later"})
        current_type = self.w.run("analyst", "repair", {"id": "one"})
        self.assertEqual(current_type["state"], "candidate-submitted")

    def test_candidate_predicts_path_changes_without_writing_scan(self):
        baseline = self.w.register(self.w.specimen(partner=True))
        before = self.w.scan("first")
        fixed = self.w.revision(baseline, fixed=True, partner=True)
        fixed["routes"][0]["entries"] = ["safe-preview"]
        comparison = self.w.run("editor", "inspect-candidate", {
            "before": {"package": "winter-river", "revision": 1, "digest": baseline["digest"]},
            "candidate": fixed,
        })
        public = next(row for row in comparison["comparison"] if row["channel"] == "public-web")
        self.assertTrue(any(row["change"] == "no-longer-reachable" for row in public["component_changes"]))
        self.assertEqual(public["removed_findings"][0]["id"], before["findings"][0]["id"])
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM scans"), 1)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM packages"), 1)
        self.assertEqual(self.w.register(fixed)["digest"], comparison["candidate"])

    def test_audit_segment_matches_prefix_and_rejects_changed_contents(self):
        self.w.candidate()
        chunk = self.w.run("auditor", "audit-segment", {"limit": 4})
        tail = self.w.run("auditor", "audit-segment", {"after": chunk["next"], "limit": 100})
        self.assertEqual(tail["segment"]["prior"], chunk["end"]["digest"])
        end = verify_segment(tail["segment"])
        all_items = self.w.run("auditor", "reconcile")
        self.assertEqual(end, all_items["journal"])
        self.assertTrue(all_items["valid"])
        altered = copy.deepcopy(tail["segment"])
        altered["entries"][0]["entry"]["target"] = "different"
        with self.assertRaises(Rejected) as ctx:
            verify_segment(altered)
        self.assertEqual(ctx.exception.code, "integrity")

    def test_manifest_inspection_distinguishes_wrong_content_and_chain(self):
        initial = self.w.register()
        self.w.register(self.w.revision(initial, fixed=True))
        first = self.w.run("auditor", "inspect-sources", {"limit": 1})
        self.assertTrue(first["valid"])
        self.assertEqual(first["next"], {"package": "winter-river", "revision": 1})
        record = json.loads(self.w.desk.scalar("SELECT body FROM packages WHERE revision=2"))
        record["assets"]["captions/main.txt"]["content"] = "篡改后的合成文字"
        record["parent"] = hash_text("其他来源")
        self.w.desk.change("UPDATE packages SET body=? WHERE revision=2", encode(record))
        second = self.w.run("auditor", "inspect-sources", {"after": first["next"]})
        self.assertFalse(second["valid"])
        self.assertEqual({row["issue"] for row in second["issues"]},
                         {"predecessor-mismatch", "manifest-mismatch", "material-mismatch"})
        self.assertNotIn("篡改后的合成文字", encode(second))

    def test_reconcile_detects_drift_in_saved_findings(self):
        self.w.register()
        scan = self.w.scan("initial")
        finding = scan["findings"][0]
        altered = {**finding, "blocking": False}
        self.w.desk.change("UPDATE finding_rows SET body=? WHERE scan='initial'", encode(altered))
        checked = self.w.run("auditor", "reconcile")
        self.assertFalse(checked["valid"])
        self.assertEqual(checked["issues"], [{"kind": "scan-proof-mismatch", "scan": "initial"}])

    def test_advisory_impact_includes_only_the_actual_reopened_path(self):
        _, issued = self.w.released()
        new = self.w.case["later_notice"]
        self.w.notice_update(new)
        exposure = self.w.run("analyst", "catalogue-impact", {"channel": "public-web"})
        self.assertEqual(exposure["items"][0]["release"], issued["id"])
        self.assertEqual(len(exposure["items"][0]["newly_blocking"]), 1)
        routes = self.w.run("analyst", "advisory-routes", {
            "advisory": new["id"], "channel": "public-web",
        })
        findings = routes["items"][0]["findings"]
        self.assertEqual(findings[0]["id"], exposure["items"][0]["newly_blocking"][0])
        self.assertEqual(findings[0]["evidence"]["trail"][-1], "sidecar-loader")
        self.assertEqual(findings[0]["plan"], "desktop")
        self.assertEqual(routes["items"][0]["unknown_plans"], ["embed", "embed-unverified", "metadata-toggle"])

    def test_cli_emits_private_result_and_never_overwrites_existing(self):
        self.w.at = int(time.time()) - 3
        self.w.notice_update({**self.w.case["feed"]["notices"][0], "revision": 2})
        self.w.candidate()
        context = Path(self.w.temp.name)
        body = context / "input.json"
        out = context / "output.json"
        body.write_text(encode({"scan": "new"}), encoding="utf-8")
        command = [
            sys.executable, "-B", "-m", "screening", "release-status",
            "--root", str(self.w.root), "--actor", "publisher",
            "--input", str(body), "--output", str(out),
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=8)
        self.assertEqual(result.stdout, "")
        self.assertTrue(json.loads(out.read_text())["eligible"])
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        again = subprocess.run(command, capture_output=True, text=True, check=False, timeout=8)
        self.assertNotEqual(again.returncode, 0)
        self.assertEqual(json.loads(again.stderr)["error"], "exists")
        self.assertTrue(json.loads(out.read_text())["eligible"])

    def test_delivered_scenario_executes_all_safety_transitions(self):
        result = exercise(Path(self.w.temp.name) / "second-desk", self.w.case)
        self.assertEqual(result["initial_public_blockers"], 3)
        self.assertEqual(result["verified_public_files"], ["captions/main.txt"])
        self.assertEqual(result["released_plans"], ["desktop"])
        self.assertIn("embed-unverified", result["unknown_plans"])
        self.assertEqual(result["withdrawn"], "public-copy")
        self.assertEqual(result["republished"], "public-copy-again")
        self.assertGreaterEqual(result["audit_entries"], 20)
        self.assertTrue(DEFAULT_CASE.is_file())
