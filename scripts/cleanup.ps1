<#
.SYNOPSIS
  Removes everything created by the Sentinel Deception 2027 lab.
.DESCRIPTION
  Deletes the lab resource group (Key Vault, optional VM and network), purges the soft-deleted Key Vault,
  and removes the HoneyTokens watchlist and the two analytics rules from the Sentinel workspace.
.EXAMPLE
  ./scripts/cleanup.ps1 -WorkspaceResourceId "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<name>"
#>
param(
  [Parameter(Mandatory)] [string] $WorkspaceResourceId,
  [string] $LabResourceGroupName = 'rg-honeytoken-lab'
)
$ErrorActionPreference = 'Stop'
$sub = $WorkspaceResourceId.Split('/')[2]
$api = '2023-02-01'
$si = "https://management.azure.com$WorkspaceResourceId/providers/Microsoft.SecurityInsights"

# Rule names are deterministic: guid(workspace.id, '<key>') in Bicep. Find them by display name instead of recomputing.
$rules = az rest --method get --url "$si/alertRules?api-version=$api" --query "value[?starts_with(properties.displayName, 'HoneyTokens:')].name" -o tsv
foreach ($r in $rules) {
  Write-Host "Deleting analytics rule $r"
  az rest --method delete --url "$si/alertRules/$($r)?api-version=$api" | Out-Null
}
Write-Host 'Deleting watchlist HoneyTokens'
az rest --method delete --url "$si/watchlists/HoneyTokens?api-version=$api" | Out-Null

$vaults = az keyvault list --subscription $sub --resource-group $LabResourceGroupName --query "[].{n:name,l:location}" -o json 2>$null | ConvertFrom-Json
Write-Host "Deleting resource group $LabResourceGroupName"
az group delete --subscription $sub --name $LabResourceGroupName --yes
foreach ($v in $vaults) {
  Write-Host "Purging soft-deleted Key Vault $($v.n)"
  az keyvault purge --subscription $sub --name $v.n --location $v.l
}
Write-Host 'Done.'
