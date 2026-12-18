# IAM Access Review and SoD Checker

A small PowerShell 7 script for periodic access reviews. It scans a user entitlement export for Separation of Duties (SoD) conflicts, finds stale accounts that have not signed in recently, and builds a sign-off pack that managers can complete. It is a reporting tool only and never changes any access.

All company and staff details in the sample data are fictional. The company is "Taff Valley Services".

## Files

```
Invoke-AccessReview.ps1      The script, with comment-based help
data/
  user-entitlements.csv      Sample export of 12 users and their entitlements
  sod-rules.json             SoD rules (conflicting entitlement pairs)
output/
  sod-violations.csv         Sample result: users holding conflicting entitlements
  stale-accounts.csv         Sample result: enabled accounts with no recent sign-in
  manager-signoff-pack.csv   Sample result: findings grouped by manager for sign-off
.gitignore
```

The sample outputs in `output/` are committed so you can see the results here on GitHub.

## SoD rules

| Rule | Conflicting entitlements | Why it matters |
| --- | --- | --- |
| SOD-001 | `PurchaseOrder.Create` + `Payment.Approve` | The same person can raise a purchase order and approve the payment for it. |
| SOD-002 | `Identity.Admin` + `AuditLog.Delete` | The same person can change access and delete the audit trail of those changes. |
| SOD-003 | `Payroll.Edit` + `Payroll.Approve` | The same person can change payroll details and approve the payroll run. |

Add or change rules in `data/sod-rules.json` without editing the script.

## What it checks

- **SoD conflicts:** an enabled user holds both entitlements named in a rule.
- **Stale accounts:** an enabled account whose last sign-in is more than `-StaleDays` ago (default 90), or that has never signed in.
- **Disabled accounts** are skipped, because they cannot use their access.

## Manager sign-off pack

`manager-signoff-pack.csv` combines both types of finding into one row per issue, sorted by manager. It includes blank `Decision` (for example Keep, Remove or Investigate) and `Comments` columns so each manager can record their review. Users with no manager recorded are grouped under "No manager recorded".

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
  SoD rules checked       3
  SoD violations          3  -> sod-violations.csv
  Stale accounts          4  -> stale-accounts.csv
  Sign-off items          7  -> manager-signoff-pack.csv

SoD violations:
  TVS001  Owen Davies      SOD-001  PurchaseOrder.Create + Payment.Approve
  TVS003  Gareth Price     SOD-002  Identity.Admin + AuditLog.Delete
  TVS004  Megan Roberts    SOD-003  Payroll.Edit + Payroll.Approve

Stale accounts:
  TVS005  Dylan Hughes     No sign-in for 138 days
  TVS007  Sam Patel        No sign-in for 157 days
  TVS009  Carys Lewis      Never signed in
  TVS012  Bethan Jones     No sign-in for 108 days
```

## Ideas for later

- Add a mitigating control column, so accepted conflicts can be recorded with a reason.
- Compare this review with the previous one to highlight new findings.
- Email each manager their own section of the sign-off pack.
