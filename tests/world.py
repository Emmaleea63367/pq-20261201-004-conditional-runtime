import copy
import tempfile
from pathlib import Path

from screening.acceptance import DEFAULT_CASE
from screening.cli import operation
from screening.input import Rejected, read_json
from screening.state import Desk


class World:
    def __init__(self, testcase):
        self.testcase = testcase
        self.temp = tempfile.TemporaryDirectory()
        testcase.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "desk"
        self.case = read_json(DEFAULT_CASE)
        self.at = 1000
        Desk.create(self.root, self.case["desk"], self.at)
        self.desk = Desk(self.root)
        testcase.addCleanup(self.close)
        for member in self.case["members"]:
            self.run("admin", "add-member", member)
        for rule in self.case["policies"]:
            self.run("admin", "install-policy", rule)
        self.feed = self.run("admin", "publish-feed", self.case["feed"])

    def close(self):
        self.desk.db.close()

    def reopen(self):
        self.close()
        self.desk = Desk(self.root)

    def run(self, actor, command, body=None):
        return operation(self.desk, actor, command, body if body is not None else {}, self.at)

    def rejects(self, code, actor, command, data):
        with self.testcase.assertRaises(Rejected) as caught:
            self.run(actor, command, data)
        self.testcase.assertEqual(caught.exception.code, code)

    def specimen(self, *, partner=False, clean=True):
        body = copy.deepcopy(self.case["package"])
        if not partner:
            body["routes"] = [row for row in body["routes"] if row["channel"] == "public-web"]
        if clean:
            for route in body["routes"]:
                route["assets"] = ["captions/main.txt"]
        return body

    def register(self, body=None):
        return self.run("editor", "register-package", self.specimen() if body is None else body)

    def scan(self, id_value, *, revision=1, channel="public-web", package="winter-river",
             plan="desktop", label=None):
        return self.run("analyst", "scan-package", {
            "id": id_value, "package": package, "channel": channel, "revision": revision, "plan": plan,
        })

    def revision(self, parent, *, fixed=False, partner=False):
        body = self.specimen(partner=partner)
        body.update(revision=2, parent=parent["digest"])
        if fixed:
            body["components"][1].update(self.case["fixed_component"])
        return body

    def notice_update(self, notice):
        self.at += 1
        self.feed = self.run("admin", "publish-feed", {
            "sequence": self.feed["sequence"] + 1, "previous": self.feed["digest"], "notices": [notice],
        })
        return self.feed

    def candidate(self):
        initial = self.register()
        source = self.scan("initial")
        fixed = self.revision(initial, fixed=True)
        candidate = self.register(fixed)
        self.at += 1
        return candidate, self.scan("new", revision=2)

    def released(self, id_value="release"):
        candidate, scan = self.candidate()
        issued = self.run("publisher", "issue-release", {
            "id": id_value, "package": candidate["id"], "revision": candidate["revision"],
            "channel": scan["channel"], "plans": [scan["plan"]], "previous": None,
        })
        return candidate, issued
