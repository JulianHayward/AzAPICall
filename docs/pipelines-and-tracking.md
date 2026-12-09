# Pipelines and tracking

## Azure DevOps

If your service connection uses OIDC (workload identity federation), give the task the variable [`SYSTEM_ACCESSTOKEN`](https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops&tabs=yaml#systemaccesstoken). AzAPICall needs it to renew its tokens:

```yaml
- task: AzurePowerShell@5
  displayName: 'My script'
  env:
    SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  inputs:
    azureSubscription: '$(ServiceConnection)'
    azurePowerShellVersion: LatestVersion
    pwsh: true
    ScriptType: 'InlineScript'
    Inline: |
      Install-Module -Name AzAPICall -RequiredVersion '2.1.0-preview3' -AllowPrerelease -Force -ErrorAction Stop
      $azAPICallConf = initAzAPICall
      # your calls
```

Without it, a longer run ends with this message:

```text
-ERROR: OIDC ADO - Could not find access token, check if the environment
variable 'SYSTEM_ACCESSTOKEN' exists and has valid data.
```

## Tracking

AzAPICall keeps a record of every request in `$azAPICallConf['arrayAPICallTracking']`:

```powershell
$azAPICallConf['arrayAPICallTracking'][0] | ConvertTo-Json -Depth 3
```

```json
{
  "CurrentTask": "Microsoft Graph API: Get - Groups",
  "TargetEndpoint": "MicrosoftGraph",
  "Uri": "https://graph.microsoft.com/v1.0/groups?$top=999",
  "Method": "GET",
  "TryCounter": 1,
  "TryCounterUnexpectedError": 0,
  "TryCounterConnectionRelatedError": 0,
  "RetryAuthorizationFailedCounter": null,
  "RestartDueToDuplicateNextlinkCounter": 0,
  "TimeStamp": "20220113160403417",
  "Duration": 1.3137266,
  "StatusCode": 200,
  "StatusCodePhrase": "OK",
  "RawException": null
}
```

> **Keep `-Depth` low.** After a failed request, `RawException` holds the PowerShell error. Converting it with `-Depth 10` can take minutes.

> **Export the tracking, not the configuration.** `$azAPICallConf` also holds the tokens; write out `$azAPICallConf['arrayAPICallTracking']` only.

How long do your requests take?

```powershell
$azAPICallConf['arrayAPICallTracking'].Duration | Measure-Object -Average -Maximum -Minimum
```

Which ones were not answered with a success?

```powershell
$azAPICallConf['arrayAPICallTracking'] | Where-Object { $_.StatusCode -notin 200..299 } | Group-Object StatusCode, TargetEndpoint -NoElement
```

`AzAPICallBatch` keeps [additional records](azapicallbatch.md#tracking).
