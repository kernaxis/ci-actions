"""Shared release gate for Grype JSON without caller-controlled filtering."""

import json
import re
import sys
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path

KEYS = ("id", "namespace", "package", "type", "version")
FIELDS = set(KEYS) | {"created", "expires", "reason"}
SEVERITIES = {"critical", "high", "medium", "low", "negligible", "unknown"}
FIX_STATES = {"fixed", "not-fixed", "wont-fix", "unknown"}


# Grype v0.122.1, cmd/grype/cli/commands/root.go: the only configured
# suppressions permitted by this gate are upstream kernel CVEs matched to
# header/build packages (not the running kernel). Keep in sync on upgrades.
KERNEL_HEADER_RULES = (
    ("kernel-headers", "kernel", "rpm"),
    ("linux(-.*)?-headers-.*", "linux.*", "deb"),
    ("linux-libc-dev", "linux", "deb"),
    ("linux-kbuild-.*", "linux.*", "deb"),
)


def native_kernel_header_match(match):
    if not isinstance(match, dict):
        return False
    artifact = match.get("artifact", {})
    rules = match.get("appliedIgnoreRules")
    details = match.get("matchDetails")
    if not isinstance(rules, list) or not rules:
        return False
    if not isinstance(details, list) or not details or any(
        detail["type"] != "exact-indirect-match" for detail in details
    ):
        return False
    # Compare complete serialized rule objects, not just package names.
    # An additional rule, VEX disposition or new rule shape must fail closed.
    permitted = [
        {
            "namespace": "",
            "match-type": "exact-indirect-match",
            "package": {
                "name": name, "language": "", "type": kind, "upstream-name": upstream,
            },
        }
        for name, upstream, kind in KERNEL_HEADER_RULES
        if artifact["type"] == kind
        and re.fullmatch(name, artifact["name"])
        and any(re.fullmatch(upstream, pkg["name"]) for pkg in artifact["upstreams"])
    ]
    return all(rule in permitted for rule in rules)


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def parse_date(value):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError("Dates must use YYYY-MM-DD")
    return date.fromisoformat(value)


def validate_exceptions(entries, today):
    if not isinstance(entries, list):
        raise ValueError("Exceptions must be a JSON array")
    result = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != FIELDS:
            raise ValueError("Unexpected or missing exception fields")
        if any(not isinstance(value, str) or not value.strip() for value in entry.values()):
            raise ValueError("Exception fields must be nonempty strings")
        if any("*" in entry[key] or "?" in entry[key] for key in KEYS):
            raise ValueError("Wildcards are not allowed in exception keys")
        key = tuple(entry[field] for field in KEYS)
        start, end = parse_date(entry["created"]), parse_date(entry["expires"])
        if not 0 < (end - start).days <= 7 or not start <= today < end:
            raise ValueError(f"Invalid or expired exception {key!r}; maximum seven UTC days")
        if key in result:
            raise ValueError(f"Duplicate exception: {key!r}")
        result[key] = entry
    return result


def evaluate(report, entries, today):
    exceptions = validate_exceptions(entries, today)
    used = set()
    errors = []
    counts = Counter()
    if not isinstance(report, dict) or not isinstance(report.get("matches"), list):
        raise ValueError("Missing or invalid Grype matches array")
    ignored = report.get("ignoredMatches", [])
    if not isinstance(ignored, list):
        raise ValueError("Invalid Grype ignoredMatches array")
    for match in ignored:
        if not native_kernel_header_match(match):
            raise ValueError("Unexpected filtered Grype finding")
        # These are scanner-native non-applicable kernel matches, not waivers.
        counts["native_kernel_header_suppressions"] += 1

    for match in report["matches"]:
        vuln, artifact = match["vulnerability"], match["artifact"]
        severity = vuln["severity"].lower()
        state = vuln["fix"]["state"]
        if severity not in SEVERITIES or state not in FIX_STATES:
            raise ValueError(f"Unexpected severity/fix state: {severity!r}/{state!r}")
        key = (vuln["id"], vuln["namespace"], artifact["name"], artifact["type"], artifact["version"])
        if any(not isinstance(part, str) or not part.strip() for part in key):
            raise ValueError("Invalid Grype match identity")
        counts[severity] += 1
        if severity == "critical":
            errors.append(f"Critical: {key!r} (fix state: {state})")
        elif severity == "high" and state == "fixed":
            if key in exceptions:
                used.add(key)
            else:
                errors.append(f"High with fix: {key!r}")
        elif severity == "high":
            counts["high_without_fix"] += 1

    for key in sorted(used):
        entry = exceptions[key]
        print(f"Accepted temporary exception {key!r}, expires {entry['expires']}: {entry['reason']!r}")
    for key in sorted(exceptions.keys() - used):
        errors.append(f"Unused exception; remove or review: {key!r}")
    return counts, errors


def main():
    report_path, workspace, relative = sys.argv[1:]
    root = Path(workspace).resolve()
    candidate = Path(relative)
    path = (root / candidate).resolve()
    if candidate.is_absolute() or not path.is_relative_to(root) or path == root:
        raise ValueError("Exception file must be inside the caller repository")
    # Absence means no exceptions, not an unrestricted waiver.
    entries = read_json(path) if path.exists() else []
    counts, errors = evaluate(read_json(Path(report_path)), entries, datetime.now(timezone.utc).date())
    print("Grype occurrence counts:", json.dumps(counts, sort_keys=True))
    for error in errors:
        print("BLOCK:", error)
    return int(bool(errors))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"Invalid policy input: {exc!r}", file=sys.stderr)
        sys.exit(1)
