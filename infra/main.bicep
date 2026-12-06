// Sentinel Deception 2027 - lab template
// Plants decoy secrets (honeytokens) in a new Key Vault and wires detection into an existing Microsoft Sentinel workspace.
targetScope = 'subscription'

@description('Region for the lab resource group and Key Vault.')
param location string = 'eastus'

@description('Name of the resource group created for the lab Key Vault.')
param labResourceGroupName string = 'rg-honeytoken-lab'

@description('Resource ID of the Log Analytics workspace where Microsoft Sentinel is enabled.')
param workspaceResourceId string

@description('Object ID of the user who runs the test. Gets Key Vault Secrets Officer on the lab Key Vault only.')
param testerObjectId string

@description('Decoy secrets. Nobody should ever read these. Name them like your real secrets.')
param decoySecretNames array = [
  'sql-prod-admin-password'
  'stg-backup-connection-string'
]

@description('Ordinary-looking secrets placed next to the decoys so the vault looks real. Values are random and not used anywhere.')
param dummySecretNames array = [
  'app-api-key'
  'sql-app-connection'
  'smtp-relay-password'
]

@description('Seed for random secret values. Leave the default.')
@secure()
param valueSeed string = newGuid()

@description('Deploy an optional test VM that reads the vault through a private endpoint (use when Key Vault public access is blocked).')
param deployAttackerVm bool = false

@description('Admin password for the optional test VM. Never used for login; commands go through run-command.')
@secure()
param vmAdminPassword string = '${newGuid()}Aa1!'

var workspaceSubscriptionId = split(workspaceResourceId, '/')[2]
var workspaceResourceGroup = split(workspaceResourceId, '/')[4]
var workspaceName = last(split(workspaceResourceId, '/'))

resource labRg 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: labResourceGroupName
  location: location
}

module vault 'modules/keyvault.bicep' = {
  name: 'honeytoken-keyvault'
  scope: labRg
  params: {
    location: location
    workspaceResourceId: workspaceResourceId
    testerObjectId: testerObjectId
    decoySecretNames: decoySecretNames
    dummySecretNames: dummySecretNames
    valueSeed: valueSeed
  }
}

module sentinel 'modules/sentinel.bicep' = {
  name: 'honeytoken-sentinel'
  scope: resourceGroup(workspaceSubscriptionId, workspaceResourceGroup)
  params: {
    workspaceName: workspaceName
    vaultName: vault.outputs.vaultName
    decoySecretNames: decoySecretNames
  }
}

module attacker 'modules/attacker-vm.bicep' = if (deployAttackerVm) {
  name: 'honeytoken-attacker-vm'
  scope: labRg
  params: {
    location: location
    vaultName: vault.outputs.vaultName
    adminPassword: vmAdminPassword
  }
}

output vaultName string = vault.outputs.vaultName
output vaultUri string = vault.outputs.vaultUri
output decoySecretNames array = decoySecretNames
