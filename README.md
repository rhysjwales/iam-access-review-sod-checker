# IAM Access Review and SoD Checker

A small PowerShell 7 script for periodic access reviews. It scans a user entitlement export for Separation of Duties (SoD) conflicts, finds stale accounts that have not signed in recently, and builds a sign-off pack that managers can complete. It is a reporting tool only and never changes any access.

All company and staff details in the sample data are fictional. The company is "Taff Valley Services".

## Files

```
Invoke-AccessReview.ps1      The script, with comment-based help
data/
  user-entitlements.csv      Sample export of 12 users and their entitlements
  sod-rules.json             SoD rules (conflicting entitlement pairs, severity and action)
output/
  sod-violations.csv         Sample result: users holding conflicting entitlements
  stale-accounts.csv         Sample result: enabled accounts with no recent sign-in
  manager-signoff-pack.csv   Sample result: findings grouped by manager for sign-off
  access-review-summary.md   Sample result: executive summary by severity and manager
.gitignore
```

The sample outputs in `output/` are committed so you can see the results here on GitHub.

## SoD rules

| Rule | Conflicting entitlements | Severity | Why it matters |
| --- | --- | --- | --- |
| SOD-001 | `PurchaseOrder.Create` + `Payment.Approve` | High | The same person can raise a purchase order and approve the payment for it. |
| SOD-002 | `Identity.Admin` + `AuditLog.Delete` | High | The same person can change access and delete the audit trail of those changes. |
| SOD-003 | `Payroll.Edit` + `Payroll.Approve` | High | The same person can change payroll details and approve the payroll run. |
| SOD-004 | `Identity.Admin` + `Server.Admin` | Medium | The same person can administer servers and grant themselves identity access. |

Add or change rules in `data/sod-rules.json` without editing the script.

## What it checks

- **SoD conflicts:** an enabled user holds both entitlements named in a rule.
- **Stale accounts:** an enabled account whose last sign-in is more than `-StaleDays` ago (default 90), or that has never signed in.
- **Disabled accounts** are skipped, because they cannot use their access.

## Severity and recommended actions

Every finding gets a `Severity` and a `RecommendedAction`, which appear in all three CSV outputs.

| Finding | Severity | Recommended action |
| --- | --- | --- |
| SoD conflict | Taken from the rule (`High` or `Medium`) | Taken from the rule, for example `Revoke Conflicting Entitlement` or `Manager Attestation Required` |
| Stale account, never signed in or over 150 days | High | `Disable Stale Account` |
| Stale account, over 120 days | Medium | `Disable Stale Account` |
| Stale account, otherwise past the threshold | Low | `Manager Attestation Required` |

## Executive summary

`access-review-summary.md` is a short Markdown report for managers and auditors. It shows total findings by severity, a breakdown of findings for each manager, and the top SoD risks sorted by severity.

## Manager sign-off pack

`manager-signoff-pack.csv` combines both types of finding into one row per issue, sorted by manager and then by severity. It includes blank `Decision` (for example Keep, Remove or Investigate) and `Comments` columns so each manager can record their review. Users with no manager recorded are grouped under "No manager recorded".

## Running it

Requires PowerShell 7 or later (`pwsh`).

```powershell
# Run the sample review with the default 90-day threshold
pwsh ./Invoke-AccessReview.ps1

# Use a 60-day threshold and a fixed review date
pwsh ./Invoke-AccessReview.ps1 -StaleDays 60 -AsOfDate 2026-12-18

# Show the built-in help
Get-Help ./Invoke-AccessReview.ps1 -Full
```

| Parameter | Default | Description |
| --- | --- | --- |
| `-EntitlementsCsv` | `data/user-entitlements.csv` | User entitlement export, entitlements separated by semicolons |
| `-SodRules` | `data/sod-rules.json` | SoD rules file |
| `-StaleDays` | `90` | Days without a sign-in before an account counts as stale |
| `-AsOfDate` | today | Date to check against (`yyyy-MM-dd`) |
| `-OutputDirectory` | `output` | Folder for the output files |

The script returns exit code 2 if any finding needs review, which makes it easy to use as a scheduled check.

## Sample result

Checked as of 2026-12-18 with a 90-day threshold:

```
Access review as of 2026-12-18 (stale threshold: 90 days)
------------------------------------------------------------
  Users reviewed         12
  SoD rules checked       4
  SoD violations          4  -> sod-violations.csv
  Stale accounts          4  -> stale-accounts.csv
  Sign-off items          8  -> manager-signoff-pack.csv
  Executive summary           -> access-review-summary.md

Findings by severity:
  High      5
  Medium    2
  Low       1

SoD violations:
  TVS001  Owen Davies      SOD-001  High    PurchaseOrder.Create + Payment.Approve
  TVS003  Gareth Price     SOD-002  High    Identity.Admin + AuditLog.Delete
  TVS004  Megan Roberts    SOD-003  High    Payroll.Edit + Payroll.Approve
  TVS007  Sam Patel        SOD-004  Medium  Identity.Admin + Server.Admin

Stale accounts:
  TVS005  Dylan Hughes     Medium  No sign-in for 138 days
  TVS007  Sam Patel        High    No sign-in for 157 days
  TVS009  Carys Lewis      High    Never signed in
  TVS012  Bethan Jones     Low     No sign-in for 108 days
```

## Ideas for later

- Add a mitigating control column, so accepted conflicts can be recorded with a reason.
- Compare this review with the previous one to highlight new findings.
- Email each manager their own section of the sign-off pack.
