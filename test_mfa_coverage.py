import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import mfa_coverage as mfa


def ident(name="alice", kind="human", privileged=False, methods=None, groups=None):
    item = {"name": name, "kind": kind, "privileged": privileged}
    if methods is not None:
        item["mfa"] = methods
    if groups is not None:
        item["groups"] = groups
    return item


def checks(findings):
    return sorted(f["check"] for f in findings)


class Privileged(unittest.TestCase):
    def test_privileged_without_mfa_is_critical(self):
        findings, stats = mfa.check([ident("admin1", privileged=True)])
        self.assertEqual(checks(findings), ["privileged-without-mfa"])
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(stats["privileged"], 1)
        self.assertEqual(stats["privileged_covered"], 0)

    def test_privileged_with_totp_is_clean(self):
        findings, _ = mfa.check([ident("admin1", privileged=True, methods=["totp"])])
        self.assertEqual(findings, [])

    def test_privileged_with_sms_only(self):
        findings, _ = mfa.check([ident("admin1", privileged=True, methods=["sms"])])
        self.assertEqual(checks(findings), ["privileged-weak-mfa"])
        self.assertEqual(findings[0]["severity"], "medium")

    def test_privileged_with_strong_and_weak_is_clean(self):
        findings, _ = mfa.check([ident("admin1", privileged=True, methods=["sms", "webauthn"])])
        self.assertEqual(findings, [])

    def test_privileged_string_true(self):
        item = ident("admin1", methods=["totp"])
        item["privileged"] = "true"
        findings, stats = mfa.check([item])
        self.assertEqual(findings, [])
        self.assertEqual(stats["privileged"], 1)


class Humans(unittest.TestCase):
    def test_human_without_mfa_is_high(self):
        findings, stats = mfa.check([ident("alice")])
        self.assertEqual(checks(findings), ["human-without-mfa"])
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(stats["humans"], 1)
        self.assertEqual(stats["humans_covered"], 0)

    def test_human_with_sms_is_counted_as_covered(self):
        findings, stats = mfa.check([ident("alice", methods=["sms"])])
        self.assertEqual(findings, [])
        self.assertEqual(stats["humans_covered"], 1)

    def test_none_string_counts_as_no_mfa(self):
        findings, _ = mfa.check([ident("alice", methods="none")])
        self.assertEqual(checks(findings), ["human-without-mfa"])

    def test_empty_list_counts_as_no_mfa(self):
        findings, _ = mfa.check([ident("alice", methods=[])])
        self.assertEqual(checks(findings), ["human-without-mfa"])

    def test_unknown_method_is_low(self):
        findings, _ = mfa.check([ident("alice", methods=["carrier-pigeon"])])
        self.assertEqual(checks(findings), ["unrecognised-mfa-method"])
        self.assertEqual(findings[0]["severity"], "low")


class Services(unittest.TestCase):
    def test_service_account_without_mfa_is_not_high(self):
        findings, stats = mfa.check([ident("svc-deploy", kind="service")])
        self.assertEqual(findings, [])
        self.assertEqual(stats["humans"], 0)

    def test_privileged_service_account_is_medium(self):
        findings, _ = mfa.check([ident("svc-deploy", kind="service_account", privileged=True)])
        self.assertEqual(checks(findings), ["privileged-service-account-without-mfa"])
        self.assertEqual(findings[0]["severity"], "medium")

    def test_service_kind_case_insensitive(self):
        findings, stats = mfa.check([ident("svc", kind="SERVICE")])
        self.assertEqual(findings, [])
        self.assertEqual(stats["humans"], 0)


class GroupStats(unittest.TestCase):
    def test_group_coverage_counted(self):
        identities = [
            ident("a", methods=["totp"], groups=["eng"]),
            ident("b", groups=["eng"]),
            ident("c", methods=["totp"], groups=["ops"]),
        ]
        _, stats = mfa.check(identities)
        self.assertEqual(stats["group_totals"]["eng"], 2)
        self.assertEqual(stats["group_covered"]["eng"], 1)
        self.assertEqual(stats["group_totals"]["ops"], 1)
        self.assertEqual(stats["group_covered"]["ops"], 1)

    def test_string_group_accepted(self):
        _, stats = mfa.check([ident("a", methods=["totp"], groups="eng")])
        self.assertEqual(stats["group_totals"]["eng"], 1)

    def test_service_accounts_counted_in_group_totals(self):
        _, stats = mfa.check([ident("svc", kind="service", groups=["platform"])])
        self.assertEqual(stats["group_totals"]["platform"], 1)


class Ordering(unittest.TestCase):
    def test_critical_first(self):
        findings, _ = mfa.check([ident("u1"), ident("admin1", privileged=True)])
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(findings[-1]["severity"], "high")

    def test_duplicate_identity(self):
        findings, _ = mfa.check([ident("a", methods=["totp"]), ident("a", methods=["totp"])])
        self.assertEqual(checks(findings), ["duplicate-identity"])

    def test_summary_counts(self):
        findings, _ = mfa.check([ident("u1"), ident("admin1", privileged=True)])
        counts = mfa.summarize(findings)
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(counts["high"], 1)


class Loading(unittest.TestCase):
    def write(self, payload):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_loads(self):
        path = self.write({"identities": []})
        self.assertEqual(mfa.load_input(path), [])

    def test_list_root_rejected(self):
        path = self.write([{"name": "a"}])
        with self.assertRaises(ValueError):
            mfa.load_input(path)

    def test_missing_identities(self):
        path = self.write({"users": []})
        with self.assertRaises(ValueError):
            mfa.load_input(path)


class CommandLine(unittest.TestCase):
    def setUp(self):
        payload = {"identities": [ident("admin1", privileged=True), ident("alice", methods=["totp"])]}
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.path = handle.name
        self.addCleanup(os.unlink, self.path)

    def test_exit_one_on_critical(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(mfa.main([self.path]), 1)

    def test_fail_on_never(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(mfa.main([self.path, "--fail-on", "never"]), 0)

    def test_json_output(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            mfa.main([self.path, "--json", "--fail-on", "never"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["identities"], 2)
        self.assertEqual(payload["stats"]["privileged"], 1)
        self.assertEqual(payload["summary"]["critical"], 1)

    def test_missing_file_exits_two(self):
        self.assertEqual(mfa.main(["/nonexistent/identities.json"]), 2)


if __name__ == "__main__":
    unittest.main()
