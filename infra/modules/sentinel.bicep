// Watchlist of decoys + two scheduled analytics rules in an existing Sentinel workspace.
param workspaceName string
param vaultName string
param decoySecretNames array

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

var csvRows = [for n in decoySecretNames: '${n},${vaultName}']
var csv = 'SecretName,VaultName\n${join(csvRows, '\n')}\n'

resource watchlist 'Microsoft.SecurityInsights/watchlists@2023-02-01' = {
  name: 'HoneyTokens'
  scope: workspace
  properties: {
    displayName: 'HoneyTokens'
    provider: 'sentinel-deception-2027'
    source: 'honeytokens.csv'
    itemsSearchKey: 'SecretName'
    contentType: 'text/csv'
    numberOfLinesToSkip: 0
    rawContent: csv
    description: 'Decoy Key Vault secrets. Any read is suspicious.'
  }
}

// Ingestion-time window: runs every 5 minutes but looks back 1 hour by TimeGenerated,
// and keeps only rows ingested since the previous run. This avoids missing late-arriving logs
// without creating duplicate alerts.
var decoyAccessQuery = '''
let decoys = _GetWatchlist('HoneyTokens')
    | extend WatchlistVault = tolower(tostring(column_ifexists("VaultName", "")))
    | project SecretName = tostring(SearchKey), WatchlistVault;
AzureDiagnostics
| where ingestion_time() > ago(5m)
| where ResourceProvider == "MICROSOFT.KEYVAULT" and Category == "AuditEvent"
| where OperationName in ("SecretGet", "SecretBackup")
| extend SecretName = tostring(split(id_s, "/")[4]), VaultName = tolower(Resource)
| join kind=inner decoys on SecretName
| where VaultName == WatchlistVault
// User tokens and managed identity / app tokens put the caller in different columns.
| extend CallerUpn = coalesce(tostring(column_ifexists("identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s", "")), tostring(column_ifexists("identity_claim_upn_s", "")))
| extend CallerObjectId = coalesce(tostring(column_ifexists("identity_claim_http_schemas_microsoft_com_identity_claims_objectidentifier_g", "")), tostring(column_ifexists("identity_claim_oid_g", "")))
| extend CallerAppId = tostring(column_ifexists("identity_claim_appid_g", "")), CallerType = tostring(column_ifexists("identity_claim_idtyp_s", "")), ClientInfo = tostring(column_ifexists("clientInfo_s", ""))
| project TimeGenerated, OperationName, ResultSignature, VaultName, SecretName,
          CallerType, CallerUpn, CallerObjectId, CallerAppId, CallerIPAddress, ClientInfo, ResourceId = _ResourceId
'''

var diagChangeQuery = '''
AzureActivity
| where ingestion_time() > ago(5m)
| where OperationNameValue in~ ("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE")
| where _ResourceId has "/providers/microsoft.keyvault/vaults/"
| where ActivityStatusValue in~ ("Success", "Succeeded")
| extend VaultResourceId = tostring(split(_ResourceId, "/providers/microsoft.insights/")[0])
| project TimeGenerated, OperationNameValue, VaultResourceId, Caller, CallerIpAddress
'''

resource ruleDecoy 'Microsoft.SecurityInsights/alertRules@2023-02-01' = {
  name: guid(workspace.id, 'honeytoken-decoy-secret-accessed')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'HoneyTokens: decoy Key Vault secret accessed'
    description: 'A secret listed in the HoneyTokens watchlist was read (SecretGet) or backed up (SecretBackup). No legitimate workload uses these secrets.'
    severity: 'High'
    enabled: true
    query: decoyAccessQuery
    queryFrequency: 'PT5M'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    tactics: [
      'CredentialAccess'
    ]
    techniques: [
      'T1555'
    ]
    entityMappings: [
      {
        entityType: 'Account'
        fieldMappings: [
          {
            identifier: 'AadUserId'
            columnName: 'CallerObjectId'
          }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [
          {
            identifier: 'Address'
            columnName: 'CallerIPAddress'
          }
        ]
      }
      {
        entityType: 'AzureResource'
        fieldMappings: [
          {
            identifier: 'ResourceId'
            columnName: 'ResourceId'
          }
        ]
      }
    ]
    incidentConfiguration: {
      createIncident: true
      // Late logs can make the same event match two runs. Grouping keeps them in one incident.
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT24H'
        matchingMethod: 'AllEntities'
      }
    }
    eventGroupingSettings: {
      aggregationKind: 'SingleAlert'
    }
  }
  dependsOn: [
    watchlist
  ]
}

resource ruleDiag 'Microsoft.SecurityInsights/alertRules@2023-02-01' = {
  name: guid(workspace.id, 'honeytoken-keyvault-diag-changed')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'HoneyTokens: Key Vault diagnostic settings changed or deleted'
    description: 'Audit logging for a Key Vault was changed or removed. Honeytoken detection depends on these logs.'
    severity: 'Medium'
    enabled: true
    query: diagChangeQuery
    queryFrequency: 'PT5M'
    queryPeriod: 'PT1H'
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionEnabled: false
    suppressionDuration: 'PT1H'
    tactics: [
      'DefenseEvasion'
    ]
    techniques: [
      'T1562'
    ]
    entityMappings: [
      {
        entityType: 'Account'
        fieldMappings: [
          {
            identifier: 'FullName'
            columnName: 'Caller'
          }
        ]
      }
      {
        entityType: 'IP'
        fieldMappings: [
          {
            identifier: 'Address'
            columnName: 'CallerIpAddress'
          }
        ]
      }
      {
        entityType: 'AzureResource'
        fieldMappings: [
          {
            identifier: 'ResourceId'
            columnName: 'VaultResourceId'
          }
        ]
      }
    ]
    incidentConfiguration: {
      createIncident: true
      // Late logs can make the same event match two runs. Grouping keeps them in one incident.
      groupingConfiguration: {
        enabled: true
        reopenClosedIncident: false
        lookbackDuration: 'PT24H'
        matchingMethod: 'AllEntities'
      }
    }
    eventGroupingSettings: {
      aggregationKind: 'SingleAlert'
    }
  }
}
