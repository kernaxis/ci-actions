# Shared image vulnerability policy

## Design

The Grype gate is a composite action, consistent with the existing shared
actions in this repository. Invoke it in the same runner job as the Docker
build, after building and before publishing the local image. It scans the exact
local image ID and does not pull, rebuild, push or deploy anything. Pin the
action by full commit SHA. Grype is downloaded through the pinned upstream
Anchore action; Dependabot maintains that pin here.

The raw JSON is retained as a CI artifact for seven days, including findings
without a fix. Scanner/database failures and invalid reports fail the gate.

Grype natively suppresses upstream kernel matches for certain Debian/RPM
header and build packages. The gate recognizes only the four exact native
rules of the pinned scanner, verifies the package/upstream and exclusively
indirect match details, and counts these separately in the raw report/log.
Any unknown or additional applied ignore rule fails closed. This is native
matching behavior, not a caller-owned CVE exception; direct matches,
including Critical findings, still follow the gate below. Recheck the rule
schema and regression tests when upgrading Grype.

| Severity | Result |
| --- | --- |
| Critical | Blocks, with or without a fix; no exception |
| High, fix available | Blocks unless an exact, current exception is present |
| High, no known fix | Reported, not automatically blocking |
| Medium, Low, Negligible, Unknown | Reported |

Severity alone is not proof of exploitability. A High finding may receive a
short, reviewed risk acceptance if its actual attack path is absent or otherwise
mitigated and a clean upstream update is pending. This is not a permanent
allowlist and does not claim that a vulnerability is fixed.

## Consumer example

```yaml
- uses: kernaxis/ci-actions/grype@<full-commit-sha> # release-version
  with:
    image: local-image:ci
    # optional, default .github/grype-exceptions.json
    exceptions-file: .github/grype-exceptions.json
    # use unique names if a matrix scans multiple images
    artifact-name: grype-report
```

The consumer repo should already be checked out with read-only permissions.
Use a separate exception file for each candidate image if their matches differ.

## Temporary exceptions

An optional file in the consuming repository contains JSON (no additional YAML
parser dependency). The default path is `.github/grype-exceptions.json`. An
absent file or an empty array means no exceptions. Every exception identifies
one exact finding by advisory ID, scanner namespace, package name, package type
and installed version. Copy the exact values from the raw Grype JSON. For
example, the following is an illustrative, **not approved** risk acceptance:

```json
[
  {
    "id": "CVE-2026-38753",
    "namespace": "alpine:distro:alpine:3.25",
    "package": "busybox",
    "type": "apk",
    "version": "1.38.0-r9",
    "created": "2026-12-23",
    "expires": "2026-12-30",
    "reason": "Example only: document the reviewed absence of a reachable AWK execution path and upstream image rebuild follow-up."
  }
]
```

Dates are UTC, creation inclusive and expiry exclusive at midnight. The
window is at most seven days. The CI blocks even if the image is otherwise
clean when an exception expires, is malformed or no longer matches an
otherwise blocking High finding. It never accepts a Critical finding. Each
affected binary package needs its own exact entry. Duplicate entries and
wildcards are invalid. Renewals require a new explicit review in the caller's
PR; editing dates is not automatically authorized.

A date expiring does not itself execute a CI run. Consumers wanting detection
without a new commit should schedule a daily build-and-scan job on the default
branch, **without publishing**. On a new clean upstream image, remove the
obsolete exception in the same PR that updates the base. Keep the candidate
image unchanged between scanning and publication. There is intentionally no
threshold override input.

## Rollout and test plan

1. Merge and release the shared action after its own CI passes.
2. Adopt its pinned version in one consumer first; compare findings to the
   existing Grype scan. Do not remove the old gate before validation.
3. Review any differences, including the deliberate change that Critical findings
   without a fix are now blocking. Migrate other repos separately.

Unit tests exercise unwaived findings, Critical findings without fixes,
exact-match behavior, expiry, stale and malformed exceptions, and clean scans.
The shared CI also attempts a real scan of a local scratch image, with no
publication. See [Grype JSON format](https://oss.anchore.com/docs/guides/vulnerability/json/)
and [filtering documentation](https://oss.anchore.com/docs/guides/vulnerability/filter-results/).
