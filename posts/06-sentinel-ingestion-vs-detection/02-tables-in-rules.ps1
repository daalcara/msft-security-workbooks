<#
.SYNOPSIS
  Lists the tables used by Microsoft Sentinel analytics rules (Scheduled and NRT)
  and cross-checks them with the ingested volume (Usage table).

.DESCRIPTION
  Read-only. Writes two CSV files to -OutDir:
    rules_tables.csv                      one row per rule and table it reads
    summary_tables_ingestion_vs_rules.csv one row per table: GB ingested vs rules that use it
  Table detection is a simple whole-word match against the workspace table list,
  so it can over-match (a column called like a table) - the workbook is stricter.

.EXAMPLE
  .\02-tables-in-rules.ps1 -SubscriptionId <subscription-id> -ResourceGroup <resource-group> -WorkspaceName <workspace-name>
#>
param(
    [Parameter(Mandatory)] [string] $SubscriptionId,
    [Parameter(Mandatory)] [string] $ResourceGroup,
    [Parameter(Mandatory)] [string] $WorkspaceName,
    [int] $Days = 30,
    [string] $OutDir = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
Import-Module Az.Accounts, Az.OperationalInsights

if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
Set-AzContext -Subscription $SubscriptionId | Out-Null

$wsPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"

function Get-AllPages([string] $path) {
    $items = @()
    $resp = Invoke-AzRestMethod -Path $path -Method GET
    if ($resp.StatusCode -ne 200) { throw "GET $path -> $($resp.StatusCode): $($resp.Content)" }
    $body = $resp.Content | ConvertFrom-Json
    $items += $body.value
    while ($body.nextLink) {
        $resp = Invoke-AzRestMethod -Uri $body.nextLink -Method GET
        $body = $resp.Content | ConvertFrom-Json
        $items += $body.value
    }
    $items
}

# 1) Workspace tables
Write-Host "Getting workspace tables..."
$tables = Get-AllPages "$wsPath/tables?api-version=2022-10-01" | ForEach-Object { $_.name } | Sort-Object -Unique

# 2) Analytics rules
Write-Host "Getting analytics rules..."
$rules = Get-AllPages "$wsPath/providers/Microsoft.SecurityInsights/alertRules?api-version=2024-03-01" |
    Where-Object { $_.kind -in 'Scheduled', 'NRT' }

$noTable = '(no table detected)'
$ruleTable = foreach ($r in $rules) {
    $q = $r.properties.query
    $used = $tables | Where-Object { $q -match "(?<![\w])$([regex]::Escape($_))(?![\w])" }
    # Functions/parsers (ASIM _Im_*, _ASim_*, etc.) are not tables; they are reported separately
    $funcs = [regex]::Matches($q, '(?<![\w])(_A?S?Im_\w+|_ASim_\w+|_GetWatchlist)') | ForEach-Object Value | Sort-Object -Unique
    if (-not $used) { $used = @($noTable) }
    foreach ($t in $used) {
        [pscustomobject]@{
            Rule      = $r.properties.displayName
            Kind      = $r.kind
            Enabled   = $r.properties.enabled
            Severity  = $r.properties.severity
            Table     = $t
            Functions = ($funcs -join ', ')
        }
    }
}
$ruleTable | Export-Csv "$OutDir\rules_tables.csv" -NoTypeInformation -Encoding UTF8

# 3) Ingestion per table
Write-Host "Querying ingestion ($Days days)..."
$customerId = (Get-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroup -Name $WorkspaceName).CustomerId
$kql = @"
Usage
| where TimeGenerated > ago($($Days)d)
| summarize BillableGB = round(sumif(Quantity, IsBillable == true) / 1024, 2), TotalGB = round(sum(Quantity) / 1024, 2) by DataType
"@
$usage = (Invoke-AzOperationalInsightsQuery -WorkspaceId $customerId -Query $kql).Results

# 4) Cross-check: table -> GB ingested -> number of enabled rules
$enabledByTable = $ruleTable | Where-Object Enabled | Group-Object Table -AsHashTable -AsString
$allByTable     = $ruleTable | Group-Object Table -AsHashTable -AsString

$summary = foreach ($u in $usage) {
    $t = $u.DataType
    [pscustomobject]@{
        Table        = $t
        BillableGB   = [double]$u.BillableGB
        TotalGB      = [double]$u.TotalGB
        EnabledRules = if ($enabledByTable -and $enabledByTable[$t]) { @($enabledByTable[$t]).Count } else { 0 }
        TotalRules   = if ($allByTable -and $allByTable[$t]) { @($allByTable[$t]).Count } else { 0 }
        RuleNames    = if ($enabledByTable -and $enabledByTable[$t]) { ($enabledByTable[$t].Rule | Sort-Object -Unique) -join ' | ' } else { '' }
    }
}
# Tables used by rules but with no ingestion in the period
$ingested = $usage.DataType
$summary += $ruleTable | Where-Object { $_.Table -notin $ingested -and $_.Table -ne $noTable } |
    Group-Object Table | ForEach-Object {
        [pscustomobject]@{
            Table = $_.Name; BillableGB = 0; TotalGB = 0
            EnabledRules = @($_.Group | Where-Object Enabled).Count
            TotalRules = $_.Count
            RuleNames = ($_.Group.Rule | Sort-Object -Unique) -join ' | '
        }
    }

$summary = $summary | Sort-Object BillableGB -Descending
$summary | Export-Csv "$OutDir\summary_tables_ingestion_vs_rules.csv" -NoTypeInformation -Encoding UTF8

Write-Host "`nScheduled/NRT rules: $($rules.Count)"
Write-Host "Tables with ingestion and NO enabled rules (worth reviewing cost / data lake tier):" -ForegroundColor Yellow
$summary | Where-Object { $_.BillableGB -gt 0 -and $_.EnabledRules -eq 0 } | Format-Table Table, BillableGB -AutoSize
Write-Host "Tables used by rules but with NO data in $Days days (blind rules):" -ForegroundColor Red
$summary | Where-Object { $_.TotalGB -eq 0 } | Format-Table Table, EnabledRules, RuleNames -AutoSize
Write-Host "CSV files written to $OutDir"
