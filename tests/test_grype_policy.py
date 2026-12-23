import importlib.util
import unittest
from datetime import date
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "grype_policy", Path(__file__).resolve().parents[1] / "lib" / "grype_policy.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

TODAY = date(2026, 12, 23)


def match(severity="High", state="fixed", package="busybox", version="1.38.0-r9"):
    return {
        "vulnerability": {
            "id": "CVE-2026-38753", "namespace": "alpine:distro:alpine:3.25",
            "severity": severity, "fix": {"state": state},
        },
        "artifact": {"name": package, "type": "apk", "version": version},
    }


def native_ignored(name="linux-libc-dev", upstream="linux", kind="deb",
                   name_rule="linux-libc-dev", upstream_rule="linux"):
    finding = match(severity="Low", package=name, version="6.1.1")
    finding["artifact"].update(type=kind, upstreams=[{"name": upstream}])
    finding["matchDetails"] = [{"type": "exact-indirect-match"}]
    finding["appliedIgnoreRules"] = [{
        "namespace": "",
        "match-type": "exact-indirect-match",
        "package": {"name": name_rule, "language": "", "type": kind,
                    "upstream-name": upstream_rule},
    }]
    return finding


def exception(**overrides):
    entry = {
        "id": "CVE-2026-38753", "namespace": "alpine:distro:alpine:3.25",
        "package": "busybox", "type": "apk", "version": "1.38.0-r9",
        "created": "2026-12-22", "expires": "2026-12-29",
        "reason": "Synthetic test exception, not an actual risk acceptance.",
    }
    entry.update(overrides)
    return entry


class GateTests(unittest.TestCase):
    def evaluate(self, matches, entries=(), today=TODAY):
        return policy.evaluate({"matches": matches}, list(entries), today)

    def test_clean_report(self):
        self.assertEqual(self.evaluate([])[1], [])

    def test_high_with_fix_blocks(self):
        self.assertTrue(self.evaluate([match()])[1])

    def test_high_without_fix_reports(self):
        counts, errors = self.evaluate([match(state="not-fixed")])
        self.assertEqual(counts["high_without_fix"], 1)
        self.assertFalse(errors)

    def test_critical_without_fix_blocks(self):
        self.assertTrue(self.evaluate([match("Critical", "not-fixed")])[1])

    def test_critical_cannot_be_waived(self):
        self.assertTrue(self.evaluate([match("Critical")], [exception()])[1])

    def test_medium_is_report_only(self):
        self.assertFalse(self.evaluate([match("Medium")])[1])

    def test_active_exception(self):
        self.assertFalse(self.evaluate([match(), match()], [exception()])[1])

    def test_different_package_or_version_blocks(self):
        for other in (match(package="ssl_client"), match(version="1.38.0-r8")):
            with self.subTest(other=other):
                self.assertTrue(self.evaluate([match(), other], [exception()])[1])

    def test_expired_on_end_date(self):
        with self.assertRaises(ValueError):
            self.evaluate([match()], [exception()], date(2026, 12, 29))

    def test_future_or_overlong_dates(self):
        for entry in (exception(created="2026-12-24"), exception(expires="2026-12-30")):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                self.evaluate([match()], [entry])

    def test_unused_exception_blocks_even_clean_image(self):
        self.assertTrue(self.evaluate([], [exception()])[1])

    def test_no_longer_fixed_or_severe_is_unused(self):
        self.assertTrue(self.evaluate([match(state="unknown")], [exception()])[1])

    def test_duplicate_wildcard_or_missing_reason_rejected(self):
        for entries in ([exception(), exception()], [exception(package="*")], [exception(reason=" ")]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                self.evaluate([match()], entries)

    def test_bad_report_fails_closed(self):
        for report in ({}, {"matches": None}, {"matches": [], "ignoredMatches": [{}]}):
            with self.subTest(report=report), self.assertRaises(ValueError):
                policy.evaluate(report, [], TODAY)

    def test_native_kernel_header_suppressions_report_only(self):
        for finding in (
            native_ignored(),
            native_ignored("kernel-headers", "kernel", "rpm", "kernel-headers", "kernel"),
            native_ignored("linux-cloud-headers-6.1", "linux-cloud", "deb",
                           "linux(-.*)?-headers-.*", "linux.*"),
            native_ignored("linux-kbuild-6.1", "linux", "deb",
                           "linux-kbuild-.*", "linux.*"),
        ):
            with self.subTest(finding=finding):
                counts, errors = policy.evaluate(
                    {"matches": [], "ignoredMatches": [finding]}, [], TODAY
                )
                self.assertEqual(counts["native_kernel_header_suppressions"], 1)
                self.assertFalse(errors)

    def test_unknown_or_additional_ignore_rule_blocks(self):
        for rules in ([], [{"vulnerability": "CVE-2026-38753"}],
                      native_ignored()["appliedIgnoreRules"] + [{"reason": "unreviewed"}]):
            finding = native_ignored()
            finding["appliedIgnoreRules"] = rules
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                policy.evaluate({"matches": [], "ignoredMatches": [finding]}, [], TODAY)

    def test_native_rule_must_match_artifact_and_only_indirect_details(self):
        for finding in (
            native_ignored(name="busybox"),
            native_ignored(upstream="openssl"),
            native_ignored(kind="apk"),
        ):
            with self.subTest(finding=finding), self.assertRaises(ValueError):
                policy.evaluate({"matches": [], "ignoredMatches": [finding]}, [], TODAY)
        finding = native_ignored()
        finding["matchDetails"].append({"type": "exact-direct-match"})
        with self.assertRaises(ValueError):
            policy.evaluate({"matches": [], "ignoredMatches": [finding]}, [], TODAY)

    def test_native_suppression_does_not_weaken_active_gate(self):
        report = {"matches": [match("Critical", "not-fixed")],
                  "ignoredMatches": [native_ignored()]}
        self.assertTrue(policy.evaluate(report, [], TODAY)[1])
        report["matches"] = []
        self.assertTrue(policy.evaluate(report, [exception()], TODAY)[1])

    def test_malformed_ignored_matches_blocks(self):
        for ignored in (None, {}, "", 0):
            with self.subTest(ignored=ignored), self.assertRaises(ValueError):
                policy.evaluate({"matches": [], "ignoredMatches": ignored}, [], TODAY)

    def test_unknown_fix_state_rejected(self):
        with self.assertRaises(ValueError):
            self.evaluate([match(state="unexpected")])

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            policy.unique_object([("id", "A"), ("id", "B")])
