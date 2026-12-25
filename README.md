# mfa-coverage-check

An offline report of MFA coverage from an identity export, with privileged
accounts first.

"MFA coverage is 94 percent" is a number that hides the accounts that matter. The
privileged account without a second factor, the break-glass login that predates
the policy, the service account with a static key: none of them move the
percentage much, and all of them are the accounts an attacker wants.

Educational prototype by Dahoba. Initial code is AI-assisted. It reads a JSON
export and has not been run against a real directory.

## What it reports

| Check | Severity | Meaning |
| --- | --- | --- |
| `privileged-without-mfa` | critical | Privileged human account with no MFA |
| `human-without-mfa` | high | Human account with no MFA |
| `privileged-weak-mfa` | medium | Privileged account protected only by SMS, voice or email |
| `privileged-service-account-without-mfa` | medium | Privileged service account with no MFA; check the credential instead |
| `unrecognised-mfa-method` | low | Method is not in the strong or weak list |
| `duplicate-identity` | low | Same identity appears twice |

Strong methods: `webauthn`, `fido2`, `passkey`, `hardware`, `totp`,
`authenticator`, `push`. Weak methods: `sms`, `voice`, `email`, `call`. A
privileged account with both a weak and a strong method is counted as strong.

Service accounts are excluded from the human coverage percentage on purpose:
they cannot register a second factor, and the control for them is a short-lived,
scoped credential. A privileged service account is still reported, as a prompt to
check that.

## Input format

```json
{
  "identities": [
    {"name": "sara.ops@example.sa", "kind": "human", "privileged": true,
     "mfa": ["webauthn"], "groups": ["cloud-ops"]},
    {"name": "svc-terraform", "kind": "service_account", "privileged": true, "groups": ["platform"]}
  ]
}
```

`kind` is `human` or `service` / `service_account`. `privileged` accepts a boolean
or `true`/`yes`/`admin`. `mfa` is a list of method names, or a single string.

`sample-identities.json` has seven identities: two privileged humans, one with
hardware key and one with nothing, a finance user on SMS, an intern with no MFA, a
privileged service account, an ordinary service account, and an operations lead
on SMS only.

## Usage

```
python3 mfa_coverage.py sample-identities.json
```

Output on the sample file:

```
mfa-coverage-check: 5 human account(s), 60% with MFA; 4 privileged, 50% with MFA
  critical 1 | high 1 | medium 2 | low 0

  cloud-ops        3 account(s), 67% with MFA
  domain-admins    1 account(s), 0% with MFA

CRITICAL admin.local        privileged-without-mfa  privileged human account with no MFA registered
HIGH     intern1@example.sa human-without-mfa       human account with no MFA registered
```

Options:

```
--json                 findings and stats as JSON
--fail-on {low,medium,high,critical,never}
                       exit 1 when a finding at or above this severity exists
                       (default: high)
```

Exit codes: `0` clean or below the threshold, `1` findings at or above the
threshold, `2` the input could not be read.

## Where it fits

Run it monthly against the directory export and put the privileged row in front
of whoever owns identity. The percentage is for the trend line; the privileged
list is for the work.

`[TO FILL: which directory export you would use and who owns the privileged
account list]`

## Limits

- It reads the registered method, not the enforced policy. A registered factor
  that can be skipped by a legacy protocol does not protect the account.
- It cannot see conditional access, sign-in risk or device compliance.
- It trusts the `privileged` flag. If the export does not mark privileged
  accounts, the most important check in the tool does nothing.
- Service accounts are treated as a group, not individually assessed.

## Tests

```
python3 -m unittest -v test_mfa_coverage
```

CI runs the tests and the sample check on every push
(`.github/workflows/tests.yml`). `[VERIFY: test count and local run result]`
`[VERIFY: CI run status]`

## Related

- `credential-report-audit` reviews IAM user credentials and key age.
- `iam-pathfinder` looks at privilege escalation paths.
- `control-evidence-map` tracks whether each control has current evidence.
