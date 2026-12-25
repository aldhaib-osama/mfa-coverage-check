#!/usr/bin/env python3
"""Report MFA coverage from an identity export, offline.

Input is a JSON file with a list of identities: name, kind (human or service),
whether the account is privileged, the MFA method registered (if any), and the
groups it belongs to. The tool reports privileged accounts without MFA, human
accounts without MFA, privileged accounts protected only by a weak method, and
coverage by group.

Standard library only. Educational prototype, not an identity provider integration.
"""

import argparse
import json
import sys

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
STRONG_METHODS = {"webauthn", "fido2", "passkey", "hardware", "totp", "authenticator", "push"}
WEAK_METHODS = {"sms", "voice", "email", "call"}
SERVICE_KINDS = {"service", "service_account", "serviceaccount", "bot", "machine"}


def load_input(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict):
        identities = data.get("identities")
    else:
        identities = None
    if not isinstance(identities, list):
        raise ValueError("input needs an 'identities' list")
    return identities


def normalise(value):
    return str(value or "").strip().lower()


def is_true(value):
    if isinstance(value, bool):
        return value
    return normalise(value) in ("yes", "true", "y", "1", "privileged", "admin")


def is_service(identity):
    return normalise(identity.get("kind")) in SERVICE_KINDS


def mfa_methods(identity):
    raw = identity.get("mfa")
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    return [normalise(m) for m in raw if normalise(m) not in ("", "none", "null", "false")]


def strength(methods):
    if not methods:
        return "none"
    if any(m in STRONG_METHODS for m in methods):
        return "strong"
    if any(m in WEAK_METHODS for m in methods):
        return "weak"
    return "unknown"


def check(identities):
    findings = []
    seen = set()
    group_totals = {}
    group_covered = {}
    humans = 0
    humans_covered = 0
    privileged = 0
    privileged_covered = 0

    for index, identity in enumerate(identities):
        if not isinstance(identity, dict):
            continue
        name = str(identity.get("name") or identity.get("upn") or "identity-%d" % (index + 1))
        if name in seen:
            findings.append(
                {
                    "check": "duplicate-identity",
                    "severity": "low",
                    "identity": name,
                    "detail": "the same identity appears more than once",
                }
            )
        seen.add(name)

        service = is_service(identity)
        priv = is_true(identity.get("privileged"))
        level = strength(mfa_methods(identity))
        groups = identity.get("groups") or []
        if isinstance(groups, str):
            groups = [groups]

        if not service:
            humans += 1
            if level != "none":
                humans_covered += 1
        if priv:
            privileged += 1
            if level != "none":
                privileged_covered += 1

        for group in groups:
            group = str(group).strip()
            if not group:
                continue
            group_totals[group] = group_totals.get(group, 0) + 1
            if level != "none":
                group_covered[group] = group_covered.get(group, 0) + 1

        if service:
            if priv and level == "none":
                findings.append(
                    {
                        "check": "privileged-service-account-without-mfa",
                        "severity": "medium",
                        "identity": name,
                        "detail": "privileged service account has no MFA; confirm the credential is short-lived and scoped",
                    }
                )
            continue

        if priv and level == "none":
            findings.append(
                {
                    "check": "privileged-without-mfa",
                    "severity": "critical",
                    "identity": name,
                    "detail": "privileged human account with no MFA registered",
                }
            )
        elif level == "none":
            findings.append(
                {
                    "check": "human-without-mfa",
                    "severity": "high",
                    "identity": name,
                    "detail": "human account with no MFA registered",
                }
            )
        elif priv and level == "weak":
            findings.append(
                {
                    "check": "privileged-weak-mfa",
                    "severity": "medium",
                    "identity": name,
                    "detail": "privileged account protected only by a weak method (%s)" % ", ".join(mfa_methods(identity)),
                }
            )
        elif level == "unknown":
            findings.append(
                {
                    "check": "unrecognised-mfa-method",
                    "severity": "low",
                    "identity": name,
                    "detail": "MFA method %r is not in the strong or weak list" % ", ".join(mfa_methods(identity)),
                }
            )

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["identity"], f["check"]))
    stats = {
        "humans": humans,
        "humans_covered": humans_covered,
        "privileged": privileged,
        "privileged_covered": privileged_covered,
        "group_totals": group_totals,
        "group_covered": group_covered,
    }
    return findings, stats


def summarize(findings):
    counts = {name: 0 for name in ("critical", "high", "medium", "low")}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def percent(part, total):
    return (100.0 * part / total) if total else 100.0


def render_text(findings, stats):
    counts = summarize(findings)
    lines = [
        "mfa-coverage-check: %d human account(s), %.0f%% with MFA; %d privileged, %.0f%% with MFA"
        % (
            stats["humans"],
            percent(stats["humans_covered"], stats["humans"]),
            stats["privileged"],
            percent(stats["privileged_covered"], stats["privileged"]),
        )
    ]
    lines.append(
        "  critical %d | high %d | medium %d | low %d"
        % (counts["critical"], counts["high"], counts["medium"], counts["low"])
    )
    if stats["group_totals"]:
        lines.append("")
        for group in sorted(stats["group_totals"]):
            total = stats["group_totals"][group]
            covered = stats["group_covered"].get(group, 0)
            lines.append("  %-30s %3d account(s), %.0f%% with MFA" % (group, total, percent(covered, total)))
    if findings:
        lines.append("")
        for finding in findings:
            lines.append(
                "%-8s %-28s %-38s %s"
                % (finding["severity"].upper(), finding["identity"], finding["check"], finding["detail"])
            )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Report MFA coverage, with privileged accounts first."
    )
    parser.add_argument("path", help="JSON file with an identities list")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=["low", "medium", "high", "critical", "never"],
        help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    args = parser.parse_args(argv)

    try:
        identities = load_input(args.path)
    except (OSError, ValueError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    findings, stats = check(identities)
    if args.json:
        print(
            json.dumps(
                {
                    "identities": len(identities),
                    "stats": stats,
                    "findings": findings,
                    "summary": summarize(findings),
                },
                indent=2,
            )
        )
    else:
        print(render_text(findings, stats))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
