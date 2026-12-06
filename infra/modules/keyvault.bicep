// Key Vault (RBAC), decoy + dummy secrets, audit logs to Sentinel workspace, tester role.
param location string
param workspaceResourceId string
param testerObjectId string
param decoySecretNames array
param dummySecretNames array
@secure()
param valueSeed string

var vaultName = 'kv-ht-${uniqueString(resourceGroup().id)}'
var allSecretNames = concat(dummySecretNames, decoySecretNames)

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    publicNetworkAccess: 'Enabled'
  }
}

// Same naming and value shape for decoys and dummies so they cannot be told apart.
resource secrets 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = [for name in allSecretNames: {
  parent: vault
  name: name
  properties: {
    value: base64('${valueSeed}${name}')
    contentType: 'text/plain'
  }
}]

resource audit 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-sentinel'
  scope: vault
  properties: {
    workspaceId: workspaceResourceId
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
    ]
  }
}

// Key Vault Secrets Officer
var secretsOfficerRoleId = 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7'

resource testerRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, testerObjectId, secretsOfficerRoleId)
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', secretsOfficerRoleId)
    principalId: testerObjectId
    principalType: 'User'
  }
}

output vaultName string = vault.name
output vaultUri string = vault.properties.vaultUri
