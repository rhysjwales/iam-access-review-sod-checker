<#
.SYNOPSIS
    Runs an access review: finds Separation of Duties (SoD) conflicts and stale accounts.

.DESCRIPTION
    Reads a user entitlement export and:
      - checks each user's entitlements against the SoD rules
      - flags enabled accounts that have not signed in for more than the stale
        threshold (default 90 days), or that have never signed in
      - builds a manager sign-off pack with one row per finding and blank
        Decision and Comments columns for the manager to complete

    Writes sod-violations.csv, stale-accounts.csv and manager-signoff-pack.csv.
    The script only reads the export and never changes any access.

.PARAMETER EntitlementsCsv
    User entitlement export. Entitlements are separated by semicolons.
    Default is ./data/user-entitlements.csv.

.PARAMETER SodRules
    SoD rules JSON. Default is ./data/sod-rules.json.

.PARAMETER StaleDays
    Days without a sign-in before an enabled account counts as stale. Default is 90.

.PARAMETER AsOfDate
    Date to check against, yyyy-MM-dd. Defaults to today.

.PARAMETER OutputDirectory
    Folder for the output files. Default is ./output.

.EXAMPLE
    pwsh ./Invoke-AccessReview.ps1

.EXAMPLE
    pwsh ./Invoke-AccessReview.ps1 -StaleDays 60 -AsOfDate 2026-12-18
#>
[CmdletBinding()]
param(
    [string]$EntitlementsCsv = (Join-Path $PSScriptRoot 'data/user-entitlements.csv'),
    [string]$SodRules = (Join-Path $PSScriptRoot 'data/sod-rules.json'),
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 90,
    [string]$AsOfDate = (Get-Date -Format 'yyyy-MM-dd'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'output')
)

$ErrorActionPreference = 'Stop'

foreach ($path in $EntitlementsCsv, $SodRules) {
    if (-not (Test-Path -LiteralPath $path)) { throw "File not found: $path" }
}

$reviewDate = [datetime]::ParseExact($AsOfDate, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
$users = @(Import-Csv -LiteralPath $EntitlementsCsv)
$rules = @((Get-Content -LiteralPath $SodRules -Raw | ConvertFrom-Json).Rules)

$violations = [System.Collections.Generic.List[object]]::new()
$stale = [System.Collections.Generic.List[object]]::new()

foreach ($user in $users) {
    $entitlements = @($user.Entitlements -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $enabled = $user.AccountEnabled -eq 'True'
    $manager = if ($user.Manager) { $user.Manager } else { 'No manager recorded' }

    # SoD: a conflict exists when the user holds both entitlements in a rule.
    # Disabled accounts are skipped, as they cannot use their access.
    if ($enabled) {
        foreach ($rule in $rules) {
            if ($rule.EntitlementA -in $entitlements -and $rule.EntitlementB -in $entitlements) {
                $violations.Add([pscustomobject]@{
                    EmployeeId   = $user.EmployeeId
                    DisplayName  = $user.DisplayName
                    Department   = $user.Department
                    Manager      = $manager
                    RuleId       = $rule.RuleId
                    Conflict     = "$($rule.EntitlementA) + $($rule.EntitlementB)"
                    Risk         = $rule.Risk
                    Description  = $rule.Description
                })
            }
        }
    }

    # Stale: enabled accounts with no sign-in, or a sign-in older than the threshold.
    if ($enabled) {
        $lastSignIn = [datetime]::MinValue
        $days = $null
        $reason = $null

        if (-not $user.LastSignIn) {
            $reason = 'Never signed in'
        }
        elseif ([datetime]::TryParseExact($user.LastSignIn, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$lastSignIn)) {
            $days = ($reviewDate - $lastSignIn).Days
            if ($days -gt $StaleDays) { $reason = "No sign-in for $days days" }
        }
        else {
            $reason = "Invalid LastSignIn '$($user.LastSignIn)'"
        }

        if ($reason) {
            $stale.Add([pscustomobject]@{
                EmployeeId       = $user.EmployeeId
                DisplayName      = $user.DisplayName
                Department       = $user.Department
                Manager          = $manager
                LastSignIn       = $user.LastSignIn
                DaysSinceSignIn  = $days
                Reason           = $reason
                Entitlements     = $user.Entitlements
            })
        }
    }
}

# Manager sign-off pack: one row per finding, grouped by manager, with blank
# Decision (Keep / Remove / Investigate) and Comments columns for sign-off.
$signoff = [System.Collections.Generic.List[object]]::new()
foreach ($v in $violations) {
    $signoff.Add([pscustomobject]@{
        Manager = $v.Manager; EmployeeId = $v.EmployeeId; DisplayName = $v.DisplayName
        FindingType = 'SoD conflict'; Finding = "$($v.RuleId): $($v.Conflict)"; Detail = $v.Description
        Decision = ''; Comments = ''
    })
}
foreach ($s in $stale) {
    $signoff.Add([pscustomobject]@{
        Manager = $s.Manager; EmployeeId = $s.EmployeeId; DisplayName = $s.DisplayName
        FindingType = 'Stale account'; Finding = $s.Reason; Detail = "Current entitlements: $($s.Entitlements)"
        Decision = ''; Comments = ''
    })
}
$signoff = @($signoff | Sort-Object Manager, DisplayName, FindingType)

# Write the outputs, keeping a header row even when a list is empty.
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

function Export-Result {
    param($Rows, [string]$Path, [string]$Header)
    if (@($Rows).Count) { $Rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8 }
    else { $Header | Set-Content -LiteralPath $Path -Encoding utf8 }
}

Export-Result $violations (Join-Path $OutputDirectory 'sod-violations.csv') 'EmployeeId,DisplayName,Department,Manager,RuleId,Conflict,Risk,Description'
Export-Result $stale (Join-Path $OutputDirectory 'stale-accounts.csv') 'EmployeeId,DisplayName,Department,Manager,LastSignIn,DaysSinceSignIn,Reason,Entitlements'
Export-Result $signoff (Join-Path $OutputDirectory 'manager-signoff-pack.csv') 'Manager,EmployeeId,DisplayName,FindingType,Finding,Detail,Decision,Comments'

# Console summary.
Write-Host ''
Write-Host "Access review as of $AsOfDate (stale threshold: $StaleDays days)"
Write-Host ('-' * 60)
Write-Host ("  Users reviewed        {0,3}" -f $users.Count)
Write-Host ("  SoD rules checked     {0,3}" -f $rules.Count)
Write-Host ("  SoD violations        {0,3}  -> sod-violations.csv" -f $violations.Count)
Write-Host ("  Stale accounts        {0,3}  -> stale-accounts.csv" -f $stale.Count)
Write-Host ("  Sign-off items        {0,3}  -> manager-signoff-pack.csv" -f $signoff.Count)

if ($violations.Count) {
    Write-Host ''
    Write-Host 'SoD violations:'
    foreach ($v in $violations) { Write-Host ("  {0,-7} {1,-16} {2,-8} {3}" -f $v.EmployeeId, $v.DisplayName, $v.RuleId, $v.Conflict) }
}
if ($stale.Count) {
    Write-Host ''
    Write-Host 'Stale accounts:'
    foreach ($s in $stale) { Write-Host ("  {0,-7} {1,-16} {2}" -f $s.EmployeeId, $s.DisplayName, $s.Reason) }
}
Write-Host ''

# Exit code 2 if anything needs review, handy for scheduled checks.
if ($violations.Count -or $stale.Count) { exit 2 }
