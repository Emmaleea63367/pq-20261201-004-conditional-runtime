import copy
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from screening.cli import operation
from screening.input import Rejected, hash_record
from screening.release import verify
from screening.state import Desk
from tests.world import World


def _issue(world, id_value, scan, **extra):
    """按当前审查的配置变体发件；显式写出包、渠道与配置，避免把全部配置一并放行。"""
    record = dict(id=id_value, package=scan["package"],
                  revision=scan["revision"], channel=scan["channel"],
                  plans=[scan["plan"]], previous=None)
    record.update(extra)
    return world.run("publisher", "issue-release", record)


class Releases(unittest.TestCase):
    def setUp(self):
        self.w = World(self)

    def _exception(self):
        base = self.w.register()
        scan = self.w.scan("old")
        key = scan["findings"][0]["id"]
        entry = {
            "id": "delayed-upgrade",
            "scan": "old",
            "finding": key,
            "package_digest": base["digest"],
            "justification": "演练中改版尚未完成",
            "control": "仅放行本次限定副本",
            "expires": self.w.at + 6,
        }
        self.w.run("editor", "request-exception", entry)
        self.w.rejects("decision", "admin", "approve-exception", {"id": entry["id"]})
        self.w.run("analyst", "review-finding", {
            "scan": "old",
            "finding": key,
            "decision": "reviewed-risk",
            "rationale": "确证受影响的构建仍在允许独立复核范围内",
        })
        self.w.run("admin", "approve-exception", {"id": entry["id"]})
        return entry

    def test_exception_is_exact_expires_and_cannot_change_frozen_context(self):
        allowed = self._exception()
        decision = self.w.run("publisher", "release-status", {"scan": "old"})
        self.assertTrue(decision["eligible"])
        issued = _issue(self.w, "temporary", self.w.run("analyst", "show-scan", {"id": "old"}))
        envelope = self.w.run("publisher", "export-release", {"id": issued["id"]})
        self.assertEqual(envelope["release"]["plans"][0]["review"][0]["exception"], allowed["id"])
        retry_scan = self.w.scan("retry")
        self.assertEqual(retry_scan["findings"][0]["id"], allowed["finding"])
        self.assertFalse(self.w.run("publisher", "release-status", {"scan": retry_scan["id"]})["eligible"])
        self.w.at = allowed["expires"]
        self.w.reopen()
        self.assertFalse(self.w.run("publisher", "check-release", {"id": issued["id"]})["active"])
        self.w.rejects("blocked", "publisher", "export-release", {"id": issued["id"]})
        historical = self.w.run("auditor", "release-basis", {"id": issued["id"], "digest": issued["digest"]})
        self.assertEqual(historical["plans"][0]["reviewed_findings"][0]["exception"], allowed["id"])

    def test_exception_applicant_cannot_review_as_same_organization(self):
        self.w.run("admin", "add-member", {
            "id": "related", "organization": "studio", "role": "analyst",
        })
        self.w.register()
        scan = self.w.scan("same")
        operation = {
            "scan": "same",
            "finding": scan["findings"][0]["id"],
            "decision": "reviewed-risk",
            "rationale": "同组织登记的处理意见",
        }
        self.w.rejects("independence", "related", "review-finding", operation)
        self.assertFalse(self.w.run("auditor", "review-summary", {"scan": "same"})["decisions"])

    def test_security_scope_and_revocation_restrict_actual_deliveries(self):
        entry = self._exception()
        issued = _issue(self.w, "temporary", self.w.run("analyst", "show-scan", {"id": "old"}))
        self.w.run("admin", "add-member", {
            "id": "partner-security",
            "role": "security",
            "organization": "partner-ops",
            "channel": "partner-review",
        })
        request = {"id": entry["id"], "reason": "收到独立限制"}
        self.w.rejects("scope", "partner-security", "revoke-exception", request)
        self.w.run("admin", "revoke-exception", request)
        self.assertTrue(self.w.run("admin", "revoke-exception", request)["replayed"])
        self.assertTrue(self.w.run("publisher", "check-release", {"id": issued["id"]})["exception_changed"])
        self.w.rejects("blocked", "publisher", "export-release", {"id": issued["id"]})

    def test_critical_asset_exposure_cannot_be_waived(self):
        self.w.register(self.w.specimen(clean=False))
        scan = self.w.scan("unsafe")
        finding = next(item for item in scan["findings"] if item["category"] == "audience-exposure")
        fake = {
            "id": "let-it-through", "scan": "unsafe", "finding": finding["id"], "expires": 1100,
            "package_digest": scan["package_digest"], "justification": "审查用途", "control": "补充观察",
        }
        self.w.rejects("decision", "editor", "request-exception", fake)
        listed = self.w.run("publisher", "finding-queue", {"scan": "unsafe", "blocking": True, "severity": "critical"})
        self.assertEqual([row["id"] for row in listed["items"]], [finding["id"]])
        self.assertEqual(listed["items"][0]["disposition"]["state"], "must-fix")

    def test_stale_release_is_not_exportable_and_offline_bytes_can_be_verified(self):
        _, issued = self.w.released()
        id_value = issued["id"]
        envelope = self.w.run("publisher", "export-release", {"id": id_value})
        self.assertEqual(verify(envelope, expected=issued["digest"], channel="public-web")["files"], ["captions/main.txt"])
        revision = {**self.w.case["policies"][0], "revision": 2, "allow_remote": True}
        self.w.run("admin", "install-policy", revision)
        self.w.rejects("blocked", "publisher", "export-release", {"id": id_value})
        check = self.w.run("auditor", "check-release", {"id": id_value})
        self.assertEqual(check["assessment"]["plans"][0]["assessment"]["stale_reasons"], ["policy-updated"])
        self.assertFalse(check["active"])
        offline = verify(envelope, expected=issued["digest"], channel="public-web")
        self.assertEqual(offline["revision"], 2)
        changed = copy.deepcopy(envelope)
        changed["release"]["desk"] = "imposter"
        changed["digest"] = hash_record(changed["release"])
        with self.assertRaises(Rejected) as caught:
            verify(changed, expected=issued["digest"])
        self.assertEqual(caught.exception.code, "integrity")

    def test_exact_expiry_of_feed_and_scan_boundaries(self):
        self.w.register(self.w.specimen(partner=True))
        self.w.scan("partner", channel="partner-review")
        bounds = self.w.case["policies"][1]
        request = {"scan": "partner"}
        self.w.at += bounds["scan_max_age"] - 1
        self.assertTrue(self.w.run("publisher", "release-status", request)["eligible"])
        self.w.at += 1
        self.assertEqual(self.w.run("publisher", "release-status", request)["stale_reasons"], ["scan-out-of-date"])
        self.w.at = 1000 + bounds["catalog_max_age"]
        self.assertEqual(self.w.run("publisher", "release-status", request)["stale_reasons"],
                         ["catalogue-out-of-date", "scan-out-of-date"])

    def test_two_concurrent_issuers_cannot_replace_same_active_baseline(self):
        candidate, scan = self.w.candidate()
        request = {"package": candidate["id"], "revision": 2, "channel": "public-web",
                   "plans": ["desktop"], "previous": None}
        gate = Barrier(2)
        at = self.w.at
        root = self.w.root

        def issue(id_value):
            with Desk(root) as desk:
                gate.wait(timeout=8)
                try:
                    return operation(desk, "publisher", "issue-release", {"id": id_value, **request}, at)
                except Rejected as error:
                    return error.code

        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(issue, "first")
            b = pool.submit(issue, "second")
            outcomes = [a.result(timeout=12), b.result(timeout=12)]
        self.assertEqual(sum(item == "conflict" for item in outcomes), 1)
        published = next(item for item in outcomes if isinstance(item, dict))
        release = self.w.run("publisher", "export-release", {"id": published["id"]})
        self.assertEqual(verify(release, expected=published["digest"])["revision"], 2)
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM releases WHERE retired_at IS NULL"), 1)

    def test_targeted_withdrawal_recovers_after_reopen_and_requires_current_scope(self):
        _, issued = self.w.released()
        new = self.w.case["later_notice"]
        self.w.notice_update(new)
        body = {"channel": "public-web", "advisory": new["id"]}
        preview = self.w.run("admin", "preview-withdrawal", body)
        self.assertEqual([row["id"] for row in preview["targets"]], [issued["id"]])
        request = {"id": "emergency", **body, "expected": "0" * 64, "reason": "合成公告确认"}
        self.w.rejects("conflict", "admin", "withdraw-affected", request)
        self.assertIsNone(self.w.run("publisher", "check-release", {"id": issued["id"]})["retired_at"])
        request["expected"] = preview["evidence"]
        withdrawn = self.w.run("admin", "withdraw-affected", request)
        self.w.reopen()
        self.assertEqual(self.w.run("admin", "withdraw-affected", request)["retired_at"], withdrawn["retired_at"])
        self.assertFalse(self.w.run("publisher", "check-release", {"id": issued["id"]})["active"])
        self.assertEqual(self.w.run("auditor", "withdrawal-status", {"id": "emergency"})["targets"],
                         withdrawn["targets"])
        historical = self.w.run("auditor", "release-basis", {"id": issued["id"], "digest": issued["digest"]})
        self.assertEqual(historical["retired_at"], withdrawn["retired_at"])

    def test_replacement_can_supersede_but_never_roll_back_after_withdrawal(self):
        base = self.w.register(self.w.specimen(partner=True))
        first = self.w.scan("partner-first", channel="partner-review")
        before = _issue(self.w, "before", first)
        revised = self.w.register(self.w.revision(base, partner=True))
        self.w.at += 1
        second = self.w.scan("partner-second", revision=2, channel="partner-review")
        after = _issue(self.w, "after", second, package=revised["id"], revision=2,
                       previous=before["digest"])
        self.w.run("admin", "revoke-release", {"id": after["id"], "reason": "合成撤回"})
        self.w.rejects("conflict", "publisher", "issue-release", {
            "id": "backwards", "package": "winter-river", "revision": 1,
            "channel": "partner-review", "plans": ["desktop"], "previous": None,
        })
        page = self.w.run("publisher", "release-history", {
            "channel": "partner-review", "package": "winter-river", "limit": 1,
        })
        self.assertEqual(page["items"][0]["id"], "after")
        prior = self.w.run("publisher", "release-history", {
            "channel": "partner-review", "package": "winter-river", "before": page["before"],
        })
        self.assertEqual(prior["items"][0]["retired_reason"], "superseded")
