# AzAPICall

[![PowerShell Gallery Version (including pre-releases)](https://img.shields.io/powershellgallery/v/AzAPICall?include_prereleases&label=PowerShell%20Gallery)](https://www.powershellgallery.com/packages/AzAPICall)

AzAPICall simplifies calls to Microsoft Azure API endpoints by managing bearer tokens, handling common API errors, and following supported pagination formats.

What changed since 1.4.2: [CHANGE_SUMMARY_1.4.2-2.1.0.md](CHANGE_SUMMARY_1.4.2-2.1.0.md) (throttling: `Retry-After`, shared waits, retry budgets; `AzAPICallBatch`; Azure Monitor metrics batch API; fixes; breaking for custom RuleSets, multi-page Storage listings and writes that get no answer).

2.1.0 is published first as a prerelease, currently `2.1.0-preview2`, on the PowerShell Gallery. Install it with `Install-Module -Name AzAPICall -AllowPrerelease`; without `-AllowPrerelease`, `Install-Module` and `Update-Module` install 1.4.2.

## Table of contents

- [AzAPICall](#azapicall)
  - [Table of contents](#table-of-contents)
  - [AzAPICall example](#azapicall-example)
    - [Get \& Set AzAPICall PowerShell module](#get--set-azapicall-powershell-module)
    - [Initialize AzAPICall](#initialize-azapicall)
    - [How to use AzAPICall](#how-to-use-azapicall)
      - [Example for Microsoft Graph](#example-for-microsoft-graph)
      - [Example for Azure Resource Manager](#example-for-azure-resource-manager)
  - [Public functions](#public-functions)
  - [AzAPICallBatch](#azapicallbatch)
    - [AzAPICallBatch examples](#azapicallbatch-examples)
  - [Supported endpoints](#supported-endpoints)
  - [General Parameters](#general-parameters)
  - [AzAPICall Parameters](#azapicall-parameters)
  - [Good to know](#good-to-know)
    - [Page sizes and pagination](#page-sizes-and-pagination)
    - [Partial results on errors](#partial-results-on-errors)
    - [Throttling and retries](#throttling-and-retries)
    - [Rules for scripts that write](#rules-for-scripts-that-write)
    - [Request timeout](#request-timeout)
    - [AzAPICall Tracking](#azapicall-tracking)
  - [Runtime environment](#runtime-environment)
    - [Azure DevOps](#azure-devops)
  - [Prerequisites](#prerequisites)
    - [PowerShell runtime](#powershell-runtime)
    - [PowerShell modules](#powershell-modules)
  - [Contribute](#contribute)

## AzAPICall example

### Get & Set AzAPICall PowerShell module

```POWERSHELL
#2.1.0 is a prerelease for now (2.1.0-preview2); without -AllowPrerelease, Install-Module installs 1.4.2
Install-Module -Name AzAPICall -AllowPrerelease
#Import-Module -Name AzAPICall
```

Connect to Azure

```POWERSHELL
Connect-AzAccount
```

### Initialize AzAPICall

```POWERSHELL
$parameters4AzAPICallModule = @{
    #SubscriptionId4AzContext = $null #specify Subscription Id #[string]
    #TenantId4AzContext = $null #specify Tenant Id #[string]
    #DebugAzAPICall = $true #[bool]
    #WriteMethod = 'Output' #Debug, Error, Host, Information, Output, Progress, Verbose, Warning (default: host) #[string]
    #DebugWriteMethod = 'Warning' #Debug, Error, Host, Information, Output, Progress, Verbose, Warning (default: host) #[string]
    #SkipAzContextSubscriptionValidation = $true #Only use in case you do not have any valid (quotaId != AAD_* & state != disabled) subscriptions in your tenant OR you do not have any permissions on Azure Resources (Management Groups, Subscriptions, Resource Groups, Resources) and but want to connect non-ARM API endpoints such as Microsoft Graph etc. #[bool]
    #AzAPICallCustomRuleSet = $object #wip #[object]
}
$azAPICallConf = initAzAPICall @parameters4AzAPICallModule
```

### How to use AzAPICall

#### Example for Microsoft Graph

Get Microsoft Entra ID groups:

```POWERSHELL
AzAPICall -uri "$($azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph)/v1.0/groups" -AzAPICallConfiguration $azAPICallConf
```

`$azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph` contains the Microsoft Graph endpoint for the Azure environment in your context, including supported sovereign clouds. You can also hardcode the public-cloud endpoint:

```POWERSHELL
AzAPICall -uri "https://graph.microsoft.com/v1.0/groups" -AzAPICallConfiguration $azAPICallConf
```

#### Example for Azure Resource Manager

List Azure Subscriptions (expect multiple results):

```POWERSHELL
AzAPICall -uri "$($azAPICallConf['azAPIEndpointUrls'].ARM)/subscriptions?api-version=2020-01-01" -AzAPICallConfiguration $azAPICallConf
```

Get Azure Subscription (expect one result):

```POWERSHELL
$subscriptionId = $azAPICallConf['checkContext'].Subscription.Id # Or specify another subscription GUID
AzAPICall -uri "$($azAPICallConf['azAPIEndpointUrls'].ARM)/subscriptions/$($subscriptionId)?api-version=2020-01-01" -AzAPICallConfiguration $azAPICallConf -listenOn Content
```

[AzAPICallExample.ps1](pwsh/AzAPICallExample.ps1)

## Public functions

- initAzAPICall

- AzAPICall
- [AzAPICallBatch](#azapicallbatch)
- getAzAPICallFunctions
- getAzAPICallRuleSet
- createBearerToken

createBearerToken example:

```POWERSHELL
$azAPICallConf = initAzAPICall
createBearerToken -AzAPICallConfiguration $azAPICallConf -targetEndPoint 'Storage'
$token = $azAPICallConf['htBearerAccessToken'].Storage # a secret: do not write it to the output or a log
```

## AzAPICallBatch

`AzAPICallBatch` (since 2.1.0) runs many requests in one call. Microsoft Graph GET requests are sent in [JSON batch](https://learn.microsoft.com/en-us/graph/json-batching) envelopes of up to 20. For every request you get what `AzAPICall` would return for it.

```POWERSHELL
$graph = $azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph
$requests = @(
    @{ id = 'users'; uri = "$graph/v1.0/users?`$top=999&`$select=id,displayName" }
    @{ id = 'groupCount'; uri = "$graph/v1.0/groups/`$count"; listenOn = 'Content'; consistencyLevel = 'eventual' }
    foreach ($groupId in $groupIds) {
        @{ id = $groupId; uri = "$graph/v1.0/groups/$groupId/transitiveMembers?`$select=id"; unhandledErrorAction = 'Continue' }
    }
)
$results = AzAPICallBatch -requests $requests -AzAPICallConfiguration $azAPICallConf -currentTask 'Graph inventory'
$results['users'].Result          # same as: AzAPICall -uri "$graph/v1.0/users?`$top=999&`$select=id,displayName" ...
$results['groupCount'].Result
```

**Requests** are hashtables (or objects) with `id` and `uri` (absolute), plus any of `method`, `body`, `listenOn`, `consistencyLevel`, `noPaging`, `validateAccess`, `skipOnErrorCode`, `currentTask`, `unhandledErrorAction`, `caller` and `saResourceGroupName`, with the same meaning as for `AzAPICall`. All requests are validated before anything is sent:

- `id` must be a unique **string**, because the result is indexed by it (`$results['1']`). A number is rejected: `$results[1]` on an ordered dictionary would select by position.
- `uri` must be a valid absolute `https://` URI; a URI that cannot be parsed (for example an empty host) is rejected.
- A `body` must be strict JSON (RFC 8259: no comments, no single quotes, not empty) when the request can travel in an envelope (the read-only actions and Azure Resource Graph queries below). Other bodies are passed to `AzAPICall` unchanged.

**Routes:**

| Request | Route |
| --- | --- |
| Microsoft Graph `v1.0` or `beta`, `GET`, `listenOn` `Value`, `Content`, `ContentProperties` or `StatusCode` | `$batch` envelopes (one API version per envelope) |
| Microsoft Graph read-only actions: `POST` with a body to `.../getByIds`, `.../getMemberGroups`, `.../getMemberObjects`, `.../checkMemberGroups` or `.../checkMemberObjects` (also with the `microsoft.graph.` prefix; `listenOn` as above) | `$batch` envelopes |
| Azure Resource Manager `GET` on the global host (`listenOn` as above), **only with `-enableARMBatch`** | ARM `/batch` envelopes |
| Azure Resource Graph queries (`POST` with a body to `{ARM}/providers/Microsoft.ResourceGraph/...`, for example `/resources`), **only with `-enableARMBatch`** | ARM `/batch` envelopes |
| ARM read-only actions on the global host, **only with `-enableARMBatch`**: `POST` to `.../providers/Microsoft.PolicyInsights/policyStates/latest/summarize` (any scope), `/providers/Microsoft.Management/getEntities`, `/providers/Microsoft.Management/serviceGroups/{id}/listAncestors`, `/providers/Microsoft.Carbon/carbonEmissionReports` | ARM `/batch` envelopes |
| Everything else: other endpoints, `Headers`, `Raw`, Microsoft Graph raw content (a `$value` segment, for example `.../photo/$value`; `$batch` would return it base64-encoded), and **every other `POST`, `PUT`, `PATCH` and `DELETE`** | `AzAPICall`, one request at a time |

Microsoft Graph raw content is recognised by the `$value` segment only. Stream properties that are read without it (for example `applications/{id}/logo` or the images of organizational branding) would travel in `$batch` and come back base64-encoded; send such requests with `AzAPICall`.

A request that is the only one of its envelope type in a round (Microsoft Graph `v1.0`, Microsoft Graph `beta`, or ARM) is also sent with `AzAPICall`. This includes the last pages of a long list: when other lists have finished, its remaining pages are fetched by `AzAPICall`'s normal paging. Exception: the next page of an Azure Resource Graph query stays in an envelope, also when it is alone, because `AzAPICall` would restart a query whose skip token repeats from its first page.

**Writes are never batched.** Only reads go into envelopes, because a failed envelope's requests are sent again one by one, and a write could then run twice. A request that changes something (for example creating a user, adding a group member, or a policy assignment `PUT`) is sent exactly once with `AzAPICall`, with its usual retries, and shows `Via` `Single`. You can mix writes and reads in one `AzAPICallBatch` call; the order in which requests run is not guaranteed, so send writes that depend on each other in separate calls.

**Result:** an ordered dictionary, keyed by `id` in input order. Each entry has:

| Property | Meaning |
| --- | --- |
| `Result` | What `AzAPICall` returns for this request. |
| `Outcome` | `Success`; `Returned` (the error handler returned a value, for example `Request_ResourceNotFound`); `Skipped` (`skipOnErrorCode`); `Failed` (unhandled error under `Continue`/`ContinueQuiet`, or a retry budget ran out). The same for requests sent with `AzAPICall` (`Via` `Single`). |
| `StatusCode`, `Error` | Last HTTP status of the request; error details (`StatusCode`, `Code`, `Message`, `Body`) when the last answer was not a success (2xx) or the request did not succeed. `Error` is empty when the request succeeded with a 2xx answer, also after earlier failed attempts; it is filled when the request ended `Returned`, `Skipped` or `Failed`, also after a 2xx answer (for example an answer that could not be parsed). With `listenOn StatusCode`, a 404 gives `Outcome` `Success`, `Result` 404, and `Error` with the server's error answer. |
| `Pages`, `Tries`, `Via` | Pages in `Result` (pages discarded by a restart are not counted), attempts (every envelope that carried the request counts, also one that failed or held no answer for it, plus the `AzAPICall` attempts; so `Tries` above 1 does not mean that the request was answered with an error), and `GraphBatch`, `ARMBatch` or `Single` (the route of the last attempt; `Single` when `AzAPICall` fetched the remaining pages). |

**Errors and retries** work per request as in `AzAPICall`: the same error rules, `Retry-After`, shared waits per quota and retry budgets (see [Throttling and retries](#throttling-and-retries)). After an envelope found a quota throttled or the token expired, the requests concerned in later envelopes wait too. With `-unhandledErrorAction Stop` (default), the first unhandled error throws and ends the call. Use `Continue` or `ContinueQuiet` (per call or per request) to get partial results and check `Outcome` and `Error`. If a whole envelope fails, its requests are sent one by one with `AzAPICall`; with `-noFallback` they end as unhandled errors instead (`Failed` under `Continue`/`ContinueQuiet`; with `Stop`, the first one throws). Under `Continue`/`ContinueQuiet`, an exception inside `AzAPICall` (for example a next link that keeps repeating) also ends only its own request as `Failed`; requests to an unknown host are rejected during validation, before anything is sent.

**ARM batching (`-enableARMBatch`, opt-in):** Azure Resource Manager has a `/batch` endpoint that the Azure portal uses but that is **not a documented API**, so it is off by default:

- Only `GET` requests, Azure Resource Graph queries and the read-only actions listed above, to the global ARM host (for example `https://management.azure.com`), are batched. Regional hosts are sent with `AzAPICall`, because one such URL makes ARM reject the whole envelope. Cost Management `query` is a read too, but is not batched: its strict quota sets the pace, so envelopes would not save time.
- `-maxBatchSize` (default 20) can be raised up to 500 for ARM. Above 20, ARM answers asynchronously; AzAPICallBatch polls the result, but this is usually slower than several envelopes of 20.
- If ARM envelopes fail twice in a row, ARM batching is switched off for the session (`$azAPICallConf['batchState']`, shared by all runspaces using the configuration) and ARM requests are sent with `AzAPICall`, also the ARM requests of the running call that were not sent yet.
- Each request still counts against the ARM limits of its subscription; a throttled subscription only delays its own requests.
- Azure Resource Graph queries are paced for the per-user quota (by default 15 queries per 5 seconds): at most `$azAPICallConf['batchState'].ARGQueriesPerRound` (15) per round, and when the quota is used up, AzAPICallBatch waits for its reset. Batching saves HTTP calls here, but not time: the quota sets the pace.

**Limits:** batching saves HTTP round trips, not quota: Microsoft Graph and ARM count every request inside an envelope. When you run `AzAPICallBatch` in `ForEach-Object -Parallel`, lower `-ThrottleLimit` accordingly: each runspace sends up to 20 requests per envelope.

**When batching pays off:** with many small reads, for example per-object Microsoft Graph requests. Measured: 6,150 per-object Graph requests (owners, app role assignments, `getMemberGroups` and others for 1,230 service principals) took 77 to 127 seconds as one `AzAPICall` each in 25 to 100 runspaces, and 13 to 15 seconds with `AzAPICallBatch` in 10 runspaces of 300 requests each (308 HTTP calls). With few requests, or with long paged lists, single calls in parallel runspaces can be faster: the envelopes of a round are sent one after another, and each waits for its slowest request. Split large inputs over a few runspaces, one `AzAPICallBatch` call each.

**Tracking:** each envelope is one record in `$azAPICallConf['arrayAPICallTracking']`, with a `CurrentTask` that starts with `AzAPICallBatch envelope:` (the envelope request has its own task name, so error rules that match a caller's task name apply to the caller's requests, not to the envelope). Each request inside an envelope adds a record to `$azAPICallConf['arrayAPICallTrackingBatchItems']`, with the same properties plus `BatchItemId`, `BatchRound`, `BatchUri` and `Via`. For very large runs, `$azAPICallConf['arrayAPICallTrackingBatchItems'] = $null` switches these records off.

### AzAPICallBatch examples

**Per-object Microsoft Graph reads, with results checked per request.** `getMemberGroups` is a read-only `POST` and travels in the envelopes too. With `ContinueQuiet`, an error ends only its own request:

```POWERSHELL
$graph = $azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph
$requests = foreach ($spId in $servicePrincipalIds) {
    @{ id = "owners:$spId"; uri = "$graph/v1.0/servicePrincipals/$spId/owners?`$select=id,displayName" }
    @{ id = "memberOf:$spId"; uri = "$graph/v1.0/servicePrincipals/$spId/getMemberGroups"; method = 'POST'; body = '{"securityEnabledOnly":false}' }
}
$results = AzAPICallBatch -requests @($requests) -AzAPICallConfiguration $azAPICallConf -unhandledErrorAction ContinueQuiet -currentTask 'Service principal details'

foreach ($entry in $results.GetEnumerator()) {
    $item = $entry.Value
    switch ($item.Outcome) {
        'Success' { <# $item.Result is what AzAPICall returns: the owners, or the group ids #> }
        'Returned' { <# an error rule returned a value, for example 'Request_ResourceNotFound' for a deleted object; $item.Result holds it #> }
        'Failed' { Write-Warning "$($entry.Key): $($item.StatusCode) $($item.Error.Code) $($item.Error.Message)" }
    }
}
```

**Azure Resource Manager, Azure Resource Graph and Policy summaries in ARM envelopes** (opt-in with `-enableARMBatch`). Resource Graph rows are returned with `listenOn = 'Content'`, as with `AzAPICall`; every page of the query is fetched:

```POWERSHELL
$arm = $azAPICallConf['azAPIEndpointUrls'].ARM
$query = @{ query = "resources | where type =~ 'microsoft.compute/virtualmachines' | project id, name, location"; options = @{ '$top' = 1000 } } | ConvertTo-Json -Depth 5 -Compress
$requests = @(
    foreach ($subscriptionId in $subscriptionIds) {
        @{ id = "resourceGroups:$subscriptionId"; uri = "$arm/subscriptions/$subscriptionId/resourcegroups?api-version=2021-04-01" }
        @{ id = "policy:$subscriptionId"; uri = "$arm/subscriptions/$subscriptionId/providers/Microsoft.PolicyInsights/policyStates/latest/summarize?api-version=2019-10-01"; method = 'POST' }
    }
    @{ id = 'virtualMachines'; uri = "$arm/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"; method = 'POST'; body = $query; listenOn = 'Content' }
)
$results = AzAPICallBatch -requests $requests -AzAPICallConfiguration $azAPICallConf -enableARMBatch -currentTask 'ARM inventory'
$results['virtualMachines'].Result                 # all rows
$results.Values | Group-Object Via -NoElement      # how the requests were sent: ARMBatch or Single
```

**Large inputs in parallel runspaces.** Split the input into chunks and send one `AzAPICallBatch` call per runspace. All runspaces share the configuration, so they share tokens and throttle waits. Import the module by path: with several versions installed, an import by name can load another version than the one your script uses.

```POWERSHELL
$azAPICallModule = Join-Path (Get-Module AzAPICall).ModuleBase 'AzAPICall.psd1'
$chunkSize = 300
$chunks = for ($i = 0; $i -lt $servicePrincipalIds.Count; $i += $chunkSize) {
    , @($servicePrincipalIds[$i..([Math]::Min($i + $chunkSize, $servicePrincipalIds.Count) - 1)])
}
$partialResults = $chunks | ForEach-Object -Parallel {
    Import-Module $using:azAPICallModule
    $graph = ($using:azAPICallConf)['azAPIEndpointUrls'].MicrosoftGraph
    $requests = foreach ($spId in $_) {
        @{ id = "appRoleAssignments:$spId"; uri = "$graph/v1.0/servicePrincipals/$spId/appRoleAssignments" }
    }
    AzAPICallBatch -requests @($requests) -AzAPICallConfiguration $using:azAPICallConf -unhandledErrorAction ContinueQuiet
} -ThrottleLimit 10

$results = [ordered]@{}   # keyed by id; the order follows the runspaces, not the input
foreach ($partial in $partialResults) {
    foreach ($entry in $partial.GetEnumerator()) { $results[$entry.Key] = $entry.Value }
}
```

## Supported endpoints

| Endpoint                                                                                                                 | Endpoint URL (AzureCloud)                                                                                    | Variable                                                                                                    |
| ------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| [Microsoft Graph](https://docs.microsoft.com/en-us/graph/api/overview?view=graph-rest-1.0)                               | `https://graph.microsoft.com`                                                                                | `$azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph`                                                        |
| [ARM (Azure Resource Management)](https://docs.microsoft.com/en-us/rest/api/resources/)                                  | `https://management.azure.com`<br>(or regional: `https://westus.management.azure.com`)                       | `$azAPICallConf['azAPIEndpointUrls'].ARM`<br>(or regional: `$azAPICallConf['azAPIEndpointUrls'].ARMwestus`) |
| [Azure Key Vault](https://docs.microsoft.com/en-us/rest/api/keyvault/)                                                   | Token only: requests to a vault are not supported yet (see below)                                            | `$azAPICallConf['azAPIEndpointUrls'].KeyVault`                                                              |
| [Log Analytics](https://docs.microsoft.com/en-us/rest/api/loganalytics/)                                                 | `https://api.loganalytics.io/v1`                                                                             | `$azAPICallConf['azAPIEndpointUrls'].LogAnalytics`                                                          |
| [Storage (blob)](https://learn.microsoft.com/en-us/rest/api/storageservices/)                                            | `https://<storageAccountName>.blob.core.windows.net` / `https://<storageAccountName>.blob.storage.azure.net` | https://_storageAccountName_.blob.core.windows.net /  https://_storageAccountName_.blob.storage.azure.net   |
| [Monitor (ingest)](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview#rest-api-call) | `https://<dce-endpoint>.ingest.monitor.azure.com` | Suffix: `$azAPICallConf['azAPIEndpointUrls'].MonitorIngest` (AzureCloud, AzureUSGovernment, AzureChinaCloud; missing in other clouds) |
| [Monitor (metrics batch)](https://learn.microsoft.com/rest/api/monitor/metrics-batch/batch) | `https://<region>.metrics.monitor.azure.com` (AzureCloud only) | Suffix: `$azAPICallConf['azAPIEndpointUrls'].MonitorMetrics` (missing in other clouds) |
| [Kusto (Azure Data Explorer)](https://learn.microsoft.com/en-us/kusto/api/rest/) | `https://<cluster>.<region>.kusto.windows.net` | Suffix: `$azAPICallConf['azAPIEndpointUrls'].Kusto`; use the full cluster URL for requests. |

**Endpoint capabilities and limitations:**

- **Key Vault:** `$azAPICallConf['azAPIEndpointUrls'].KeyVault` (`https://vault.azure.net`) is the authentication audience, not a vault-specific request URL. Data-plane requests use `https://<vault-name>.vault.azure.net/...`. The current module does not recognize those vault-specific hosts, so Key Vault data-plane routing is not currently supported despite the configured audience.
- **Storage:** Use `-listenOn Content` for XML response text or `-listenOn Raw` for the web response. The default `Value` mode does not extract Storage XML entries. XML listings are paged with `NextMarker` (2.1.0 and later): AzAPICall follows the marker until it is empty, and `-listenOn Content` then returns one XML string per page (an array when there is more than one page). Pass `-noPaging` to get the first page only, for example when your own code follows `NextMarker`.
- **Kusto (Azure Data Explorer):** Requests to `https://<cluster>.<region>.kusto.windows.net/...` are recognized. The module derives the token audience from the cluster URL. When calling `createBearerToken` directly, supply `-targetEndPoint Kusto -TargetCluster 'https://<cluster>.<region>.kusto.windows.net'`. Host matching is currently hardcoded to `.kusto.windows.net`; other cloud suffixes are not supported automatically.
- **Monitor ingestion:** Use the full ingestion endpoint supplied by Azure, with the configured `.MonitorIngest` suffix for the current cloud. Endpoint configuration does not imply that every service supports the same pagination or response format.
- **Monitor metrics batch (`metrics:getBatch`, 2.1.0 and later):** `POST https://<region>.metrics.monitor.azure.com/subscriptions/<id>/metrics:getBatch?...` with a body `{"resourceids":[...]}` (up to 50 resources of one subscription, region and resource type). The token audience is `https://metrics.monitor.azure.com`. Use `-listenOn Content`: the answer has a top-level `values` array, which the default `Value` mode does not return. There is no paging. HTTP 529 is retried as throttling. Defined for AzureCloud only, because the hosts of other clouds are not documented; elsewhere `$azAPICallConf['azAPIEndpointUrls'].MonitorMetrics` is missing, so check it before you use the endpoint.

To add an endpoint, review [setAzureEnvironment.ps1](pwsh/module/dev/AzAPICall/functions/setAzureEnvironment.ps1), the host matching in [azAPICallGetTargetEndpoint.ps1](pwsh/module/dev/AzAPICall/functions/azAPICallGetTargetEndpoint.ps1) and, for an audience that is not the endpoint URL, [createBearerToken.ps1](pwsh/module/dev/AzAPICall/functions/createBearerToken.ps1).

## General Parameters

Parameters that can be used with the initAzAPICall cmdlet

Example: [Initialize AzAPICall](#initialize-azapicall)

| Field                               |   Type   | Description                                                                                                                                                                                                                                                                                                                                                                                                                  | Required |
| ----------------------------------- | :------: | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------: |
| DebugAzAPICall                      |  `bool`  | Set to `true` to enable debug output                                                                                                                                                                                                                                                                                                                                                                                         |          |
| SubscriptionId4AzContext            | `string` | Specify if specific subscription should be used for the AzContext (Subscription Id / GUID)                                                                                                                                                                                                                                                                                                                                   |          |
| TenantId4AzContext                  | `string` | Specify Tenant be used for the AzContext (Tenant Id / GUID)                                                                                                                                                                                                                                                                                                                                                                  |          |
| WriteMethod                         | `string` | Write method. Debug, Error, Host, Information, Output, Progress, Verbose, Warning (default: host)                                                                                                                                                                                                                                                                                                                            |          |
| DebugWriteMethod                    | `string` | Write method in case of wanted or enforced debug. Debug, Error, Host, Information, Output, Progress, Verbose, Warning (default: host)                                                                                                                                                                                                                                                                                        |          |
| AzAPICallCustomRuleSet              | `object` | wip                                                                                                                                                                                                                                                                                                                                                                                                                          |          |
| GitHubRepository | `string` | Repository named in the "Please report at ..." messages of unhandled errors; tools that use AzAPICall set their own (default: `aka.ms/AzAPICall`) | |
| SkipAzContextSubscriptionValidation |  `bool`  | Only use in case you do not have any valid (quotaId != AAD_* & state != disabled) subscriptions in your tenant OR you do not have any permissions on Azure Resources (Management Groups, Subscriptions, Resource Groups, Resources) and but want to connect non-ARM API endpoints such as Microsoft Graph etc. (Per default a subscription is expected to be present in the Az context, if not then AzAPICall will throw..). |          |

## AzAPICall Parameters

Parameters that can be used with the AzAPICall cmdlet

Example: `AzAPICall -uri "https://management.azure.com/subscriptions?api-version=2020-01-01" -AzAPICallConfiguration $azAPICallConf`

| Field                  |   Type    | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |                          Info                           |
| ---------------------- | :-------: | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-----------------------------------------------------: |
| uri | `string` | Full HTTPS request URI, for example `"$($azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph)/v1.0/groups"`. | mandatory parameter ✅ |
| AzAPICallConfiguration | `object`  | Set of prebuilt (`$azAPICallConf = initAzAPICall`) variables required for AzAPICall operations (`-AzAPICallConfiguration $azAPICallConf`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |                  mandatory parameter ✅                  |
| method                 | `string`  | Method for the API request (e.g. `GET`, `POST`, ..)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |                    default is `GET`                     |
| currentTask            | `string`  | Free text field; in case of error or enabled `-DebugAzAPICall` currentTask will be output to console                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |                                                         |
| body                   | `string`  | Request Body for the API request - [Example](https://docs.microsoft.com/en-us/graph/api/group-post-owners?view=graph-rest-1.0&tabs=http#request-body)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |                                                         |
| caller | `string` | Reserved/currently inactive. The former `CustomDataCollection` debug-color behavior is commented out. | |
| consistencyLevel       | `string`  | For several [OData query parameters](https://docs.microsoft.com/en-us/graph/query-parameters) the `consistencyLevel`-header need to be set to `eventual`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |                                                         |
| listenOn               | `string`  | Depending to the expected response of the API call the following values are accepted: `Value`, `Content`, `ContentProperties`, `Headers`, `StatusCode` or `Raw`. &#128161; An example for the ARM Subscriptions API: To get _one_ defined subscription you would use `-listenOn Content`, for get/list _all_ subscriptions you would use no `-listenOn`-parameter as the default `listenOn`-value would be `Value`. Think [singular/plural](#example-for-azure-resource-manager)                                                                                                                                                                                                       |                   default is `Value`                    |
| noPaging | `switch` | Use `-noPaging` to disable automatic continuation and return only the first response page. Page size and limits are API-specific; AzAPICall does not impose a universal `$top` range. See [Page sizes and pagination](#page-sizes-and-pagination). | default is off |
| validateAccess         | `switch`  | Use this parameter if you only want to validate that the requester has permissions to the enpoint, if authorization is denied AzAPICall returns 'failed' (a 403 at once, without retries). (Using `-validateAccess` will set `noPaging` to `true`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |                                                         |
| skipOnErrorCode        | `int32[]` | In some cases _(e.g. trying to add a user to a group were the user is already a member of)_ the API responde with an http status code 400. This is an expected error. To not throw an error and exit the script, you can use this parameter and set an expected error status code like `400`. You can also pass multiple errorcodes e.g. `-skipOnErrorCode 400,409`                                                                                                                                                                                                                                                                                                                    |                                                         |
| saResourceGroupName | `string` | Storage only: the resource group of the storage account; named in the log when Storage denies access (`AuthorizationPermissionDenied`, `AuthorizationPermissionMismatch`) | |
| unhandledErrorAction | `string` | For unhandled errors in the standard handler, `Stop` throws. `Continue` logs diagnostic details, stops the current request loop, and returns already collected results. `ContinueQuiet` does the same without the parameter dump. The caller can continue, but results may be partial; later pages are not fetched. See [Partial results on errors](#partial-results-on-errors). | default is `Stop`, options: `Continue`, `ContinueQuiet` |

## Good to know

### Page sizes and pagination

Page sizes are defined by each API, not by AzAPICall. `-noPaging` disables automatic continuation and returns only the first response page; it does not set the page size. Without this switch, the module follows supported `nextLink`, Resource Graph `$skipToken` and Storage `NextMarker` responses (only for `GET` and `POST`). See the Storage notes under [Supported endpoints](#supported-endpoints).

**Which links are followed:** a next page link is followed only if it stays on the host of the request (Azure Resource Manager: also its regional hosts). For a `POST`, it must also stay on the same path, or lead to the same kind of query (see "Reads" under [Throttling and retries](#throttling-and-retries)). Any other link ends the call per `-unhandledErrorAction`.

**Microsoft Graph:** For the [list groups API](https://learn.microsoft.com/en-us/graph/api/group-list), request up to 999 groups per page using `$top`. Escape the dollar sign in a double-quoted PowerShell URI:

```POWERSHELL
AzAPICall -uri "$($azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph)/v1.0/groups?`$top=999" -AzAPICallConfiguration $azAPICallConf
```

`$top` alone does not require `-consistencyLevel eventual`. Certain [advanced directory queries](https://learn.microsoft.com/en-us/graph/aad-advanced-queries) require that header and, in many cases, `$count=true`. Check the specific API and query combination.

**Azure Resource Graph:** The default page size is 100 records and the maximum is 1,000. Set `options.$top` in the JSON request body, not a universal AzAPICall parameter:

```POWERSHELL
$body = @{
  query = 'Resources | project id, name, type | order by id asc'
  options = @{ '$top' = 1000; resultFormat = 'objectArray' }
} | ConvertTo-Json -Depth 10
AzAPICall -uri "$($azAPICallConf['azAPIEndpointUrls'].ARM)/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01" -method POST -body $body -listenOn Content -AzAPICallConfiguration $azAPICallConf
```

Automatic continuation depends on the API returning a usable token. Some Resource Graph queries cannot return a `$skipToken`; see [working with large data sets](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data).

### Partial results on errors

For errors handled by the standard error handler, `-unhandledErrorAction Stop` throws when the error cannot be handled or its applicable retry budget is exhausted. `Continue` and `ContinueQuiet` stop the current request loop and return any previously collected results, allowing the calling script to proceed. They do **not** skip the failed page and continue fetching later pages.

**Returned results may therefore be incomplete.** Inspect logs and API-call tracking before treating them as a complete inventory. `Continue` includes diagnostic details; `ContinueQuiet` omits the parameter dump but still logs the error. Some failures outside the standard handler can still throw regardless of this setting.

**To see how a request ended,** send it through [AzAPICallBatch](#azapicallbatch) with `-unhandledErrorAction ContinueQuiet`; this also works for a single request. The result says whether an empty answer is really empty (`Outcome` `Success`) or the request was denied or failed (`StatusCode`, `Error`).

**Some errors are returned, not thrown:** for a few known errors, AzAPICall returns a text instead of data, whatever `-unhandledErrorAction` is, for example `Request_ResourceNotFound` for a Microsoft Graph object that does not exist. Check for a string before you use the result.

### Throttling and retries

When a request is throttled (HTTP 429 and similar), AzAPICall waits as long as the API asks and then retries. It reads the wait from the response: `Retry-After` (seconds or HTTP date), the Cost Management `x-ms-ratelimit-microsoft.costmanagement-*-retry-after` headers, or, for Azure Resource Graph, `x-ms-user-quota-resets-after`. If the response carries none of these, AzAPICall uses its own estimate.

The wait is shared with other requests on the same quota, including requests from `ForEach-Object -Parallel` runspaces that use the same `$azAPICallConf`. Those requests wait until the throttled quota is available again instead of being throttled themselves. Quotas are tracked per scope, so a throttled subscription does not slow down requests to other subscriptions:

| Requests | Shared wait scope |
| --- | --- |
| Azure Resource Manager | per subscription (or tenant-level) and per read, write or delete (`POST` counts as a write, except `policyStates/latest/summarize`, which ARM counts as a read); the ARM `/batch` envelopes of `AzAPICallBatch` are a scope of their own |
| Azure Resource Graph | one scope |
| Cost Management query | one scope |
| Microsoft Graph | per first path segment, for example `users` or `groups` |
| Other endpoints | per host |

Retries are bounded per request: the throttle budget starts again after every successful response, so each page of a list has the full budget. When a budget is exhausted, the call ends as described in [Partial results on errors](#partial-results-on-errors). Change the settings on the configuration returned by `initAzAPICall`:

```POWERSHELL
$azAPICallConf['throttleSettings'].maxThrottleWaitSeconds = 3600
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `honourRetryAfter` | `$true` | Wait as long as the API asks. `$false` restores the estimated waits of AzAPICall 1.x. |
| `shareCooldown` | `$true` | Share the wait with other requests on the same quota. |
| `maxWaitSeconds` | `300` | Upper limit for a single wait; `0` means no limit (a wait the API asks for counts up to 24 hours). |
| `jitterMilliseconds` | `500` | Random extra wait after a shared wait, so parallel callers do not retry at the same moment. |
| `maxThrottleRetries` | `0` | Consecutive throttled retries per call; `0` means unlimited. |
| `maxThrottleWaitSeconds` | `1800` | Total throttle wait of a request until it succeeds; each page of a list starts again. `0` means unlimited. In `AzAPICallBatch`, requests that wait for the same quota share it. |
| `maxTokenRefresh` | `2` | Consecutive token refreshes per call after authentication errors (`AzAPICallBatch`: per call and endpoint). |

`AuthorizationFailed` responses are retried up to 5 times per call; each call has its own count. A denial by a deny assignment (`DenyAssignmentAuthorizationFailed`) is not retried.

HTTP 529 (Azure Monitor metrics batch API) is handled as throttling: without `Retry-After`, AzAPICall waits 2, 4, 8, 16, 32 and then 60 seconds. A 429 or 529 is handled as throttling whatever its body says (only an authorization or token error code in the body, such as `AuthorizationFailed`, takes its own rule): also when the body is not JSON (for example a gateway's HTML page) or carries a code that otherwise means a transient server error (Microsoft Graph answers some 429s with `UnknownError`).

**No answer at all:** a request that got no HTTP response (the connection was closed, the answer was cut off, the request timed out) is sent again only if it is a read. A write ends per `-unhandledErrorAction`, because the service may have carried it out; check before you repeat it. A write that cannot have reached the service (name not resolved, no connection) is still sent again (recognised on PowerShell 7.4 and later).

**Writes answered 2xx:** any 2xx status counts as a success and is not sent again. A 207 can report partial failures in its body; read it with `-listenOn Content`.

**Writes answered with a redirect (3xx)** end per `-unhandledErrorAction`: AzAPICall follows redirects for reads only.

**Server errors** are retried for every method, as in 1.4.x: 500, 502, and any status whose error code names a transient server error (for example `ServiceUnavailable`, `GatewayTimeout`, `InternalServerError`) up to 15 times (16 requests), errors without a body or with a JSON body that has no code and no message (for example `{}`) up to 5 times (6 requests), and errors with a body that is not JSON up to 6 times (7 requests). A write can therefore be sent more than once; send writes that must not run twice (for example a Logs Ingestion `POST`) with your own retry logic, or check the outcome before you resend. When a server error retried this way carries `Retry-After`, AzAPICall waits at least that long (up to `maxWaitSeconds`); a few error codes with a rule of their own keep that rule's wait. Only a 503 or 504 whose JSON error code no rule knows is limited to reads, because a write sent again could run twice.

**Reads** are `GET`, `HEAD`, the envelopes of `AzAPICallBatch` (which carry reads only), and these `POST`s: Azure Resource Graph, Cost Management, Log Analytics and Kusto queries, `metrics:getBatch`, and the Microsoft Graph and ARM read-only actions listed under [AzAPICallBatch](#azapicallbatch). ARM `POST`s count as reads on the global host only, not on regional ones.

### Rules for scripts that write

AzAPICall treats everything that is not a read (see "Reads" above) as a write.

- **Pass `-method` and a JSON string:** without `-method`, the request is sent as `GET`. Convert the body with `ConvertTo-Json`.
- **Use `-listenOn Content`:** the default `Value` returns nothing for an answer without a `value` property, for example a created object. `-listenOn StatusCode` returns most error statuses instead of handling them, also a 429, so check the number yourself.
- **Keep `-unhandledErrorAction Stop`:** with `Continue` or `ContinueQuiet`, a write that worked and one that was refused can both return nothing. If you need to continue, use [AzAPICallBatch](#azapicallbatch) and check `Outcome` and `StatusCode`.
- **Check for a string:** some known errors are returned as a text, also with `Stop`; see [Partial results on errors](#partial-results-on-errors).
- **A write can be sent more than once,** and an exception does not mean that nothing happened. Read the resource before you repeat a write. For a `POST` that must not run twice, see "Server errors" above.
- **202 means accepted, not done:** AzAPICall does not wait for the operation. Use `-listenOn Raw` and follow the `Location` or `Azure-AsyncOperation` header yourself.
- **The last writer wins:** custom headers such as `If-Match` cannot be sent.
- **Use `-noPaging`** for every `POST` that is not a paged query.
- **Keep secrets out of `-currentTask` and `-uri`:** both are logged and tracked. The body of a write is logged only with `DebugAzAPICall`.
- **Bring your own dry run:** `-WhatIf` and `$WhatIfPreference` do not stop AzAPICall. Wrap the call in `if ($PSCmdlet.ShouldProcess(...))`.
- **Do not change the Az context** (`Set-AzContext`, `Connect-AzAccount`) while a configuration is in use: new tokens come from the current context.
- **Do not rely on an order in `AzAPICallBatch`:** put a read that depends on a write into a later call.

### Request timeout

By default, AzAPICall waits for an answer without a time limit. To end requests that hang, set a limit in seconds on the configuration returned by `initAzAPICall`:

```POWERSHELL
$azAPICallConf['requestSettings'].timeoutSeconds = 300
```

The limit applies to the time until the answer starts and to a pause while it is transferred (the latter on PowerShell 7.4 and later), not to the whole transfer. A read that timed out is sent again up to 5 times (a Policy compliance summary twice; a request of `AzAPICallBatch` again on its own if its envelope kept failing); a write is not. Parts of a second are rounded up. Choose a value above your slowest request; Log Analytics queries, for example, can take 10 minutes. Token requests are not covered.

### AzAPICall Tracking

To get some insights on all API calls you can check the `$azAPICallConf['arrayAPICallTracking']` object (synchronized ArrayList)

```POWERSHELL
$azAPICallConf['arrayAPICallTracking'][0] | ConvertTo-Json -Depth 3
```

Example of a successful first request (the first attempt is tracked as `TryCounter: 1`):

```JSON
{
  "CurrentTask": "Microsoft Graph API: Get - Groups",
  "TargetEndpoint": "MicrosoftGraph",
  "Uri": "https://graph.microsoft.com/v1.0/groups?$top=999&$filter=(mailEnabled eq false and securityEnabled eq true)&$select=id,createdDateTime,displayName,description&$orderby=displayName asc&$count=true",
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

`AzAPICallBatch` adds one record per envelope (its `CurrentTask` starts with `AzAPICallBatch envelope:`) and one record per request inside an envelope to `$azAPICallConf['arrayAPICallTrackingBatchItems']`. To count requests, add both lists; see [AzAPICallBatch](#azapicallbatch), "Tracking".

On failure, `RawException` contains the PowerShell error record, not a pre-serialized JSON string. Its JSON representation depends on the error and serialization depth. Keep the depth low: an error record is deeply nested, and with `-Depth 10`, converting a single failed request can take minutes.

You can also inspect request durations:

```POWERSHELL
($azAPICallConf['arrayAPICallTracking'].Duration | Measure-Object -Average -Maximum -Minimum) | ConvertTo-Json
```

```JSON
{
  "Count": 1000,
  "Average": 0.4292551101999999,
  "Sum": null,
  "Maximum": 2.7991866,
  "Minimum": 0.263543,
  "StandardDeviation": null,
  "Property": null
}
```

## Runtime environment

### Azure DevOps

If you are using a PowerShell script within a pipeline and an `OIDC` service connection, you need to set the [`SYSTEM_ACCESSTOKEN` environment variable](https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops&tabs=yaml#systemaccesstoken) in the task of your pipeline. This allows the AzAPICall module to use it for token renewal:

```YML
  - task: AzurePowerShell@5
    displayName: 'OIDC testing with AzurePowerShell@5'
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
    inputs:
      azureSubscription: '$(ServiceConnection)'
      azurePowerShellVersion: LatestVersion
      ScriptType: 'InlineScript'
      Inline: |
        try {
            Install-Module -Name 'AzAPICall' -RequiredVersion '2.1.0-preview2' -AllowPrerelease -ErrorAction Stop
        }
        catch {
            Write-Warning '33596ac3-5aab-4704-aef2-e1de6ac71f05'
            Throw $_
        }

        # [..]
```

Otherwise, you will encounter an error message during your pipeline execution:

```text
Logging: /home/vsts/work/1/s/AzAPICall/functions/AzAPICallFunctions.ps1:1672
Line |
1672 |  …             Logging -logMessage "-ERROR: OIDC ADO - Could not find ac …
     |                ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
     | -ERROR: OIDC ADO - Could not find access token, check if the environment
     | variable 'SYSTEM_ACCESSTOKEN' exists and has valid data.
     | https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops&tabs=yaml#systemaccesstoken

##[error]PowerShell exited with code '1'.
```

## Prerequisites

### PowerShell runtime

Use a currently supported PowerShell 7 release. The offline tests of 2.1.0 ran on PowerShell 7.6; this is not a full live-Azure compatibility certification. `AzAPICallBatch` was not tested on versions older than 7.4 (see the known limitations in [CHANGE_SUMMARY_1.4.2-2.1.0.md](CHANGE_SUMMARY_1.4.2-2.1.0.md)).

The module manifest does not declare a minimum PowerShell version. Some code paths use PowerShell 7 features such as `ConvertFrom-Json -AsHashtable`, so Windows PowerShell 5.1 compatibility should not be assumed. The separate [parallel example](pwsh/AzAPICallExample.ps1) checks for PowerShell Core 7 with a minimum version of 7.0.3; that historical minimum is not a recommendation to use an unsupported release.

### PowerShell modules

| PowerShell Module |
| ----------------- |
| Az.Accounts       |

Authenticate with `Connect-AzAccount` (or the hosting pipeline's Azure login task) before initialization. The identity needs permissions for each target API and network access to its endpoint; an Azure management-plane role does not automatically grant Microsoft Graph or Storage data-plane permissions.

## Contribute

Your contribution is welcome.

See the [contribution guide](CONTRIBUTING.md) for the development layout, how stable and beta builds work, validation steps, and pull-request guidance.

Found a bug? Please open an issue; the template asks for what helps. A suspected security vulnerability should be reported privately instead: see the [security policy](SECURITY.md).

Thanks to the awesome contributors:

- Brooks Vaugn
- Kai Schulz
- Simon Wahlin
- Tim Stock
- Tim Wanierke
