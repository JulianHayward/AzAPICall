# AzAPICallBatch

`AzAPICallBatch` runs many requests in one call and returns the result of each. Reads travel together, up to 20 in one HTTP call. New in 2.1.0.

```powershell
$graph = $azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph
$requests = @(
    @{ id = 'users'; uri = "$graph/v1.0/users?`$top=999&`$select=id,displayName" }
    @{ id = 'groupCount'; uri = "$graph/v1.0/groups/`$count"; listenOn = 'Content'; consistencyLevel = 'eventual' }
)
$results = AzAPICallBatch -requests $requests -AzAPICallConfiguration $azAPICallConf
$results['users'].Result
$results['groupCount'].Result
```

## When it pays off

**Worth it:** many small reads, for example the owners of every application. A test with 6,150 Microsoft Graph requests:

| | Time |
| --- | --- |
| One `AzAPICall` per request, in 25 to 100 runspaces | 77 to 127 seconds |
| `AzAPICallBatch`, in 10 runspaces of 300 requests each | 13 to 15 seconds |

**Not worth it:** a few requests, or long lists with many pages. Here, single calls in parallel runspaces can be faster.

A batch saves HTTP calls, not quota: the API counts every request in it.

## Parameters

| Parameter | Type | Meaning |
| --- | --- | --- |
| `requests` | `object[]` | **Required.** The requests, see below. |
| `AzAPICallConfiguration` | `object` | **Required.** What `initAzAPICall` returned. |
| `unhandledErrorAction` | `string` | `Stop` (default): the first error ends everything. `Continue` or `ContinueQuiet`: an error ends only its own request. |
| `enableARMBatch` | `switch` | Also batch Azure Resource Manager reads, see [below](#azure-resource-manager). |
| `maxBatchSize` | `int` | Requests per HTTP call. Default 20, which is also the limit for Microsoft Graph. |
| `noFallback` | `switch` | If a whole batch fails, don't send its requests one by one. They end as errors. |
| `currentTask` | `string` | Your name for the call. |

## Requests

Each request is a hashtable with an `id` and a `uri`. You can add `method`, `body`, `listenOn`, `consistencyLevel`, `noPaging`, `validateAccess`, `skipOnErrorCode`, `currentTask`, `unhandledErrorAction`, `caller` and `saResourceGroupName`. They mean the same as for [AzAPICall](azapicall.md#parameters).

All requests are checked before the first one is sent:

- `id` must be a unique **string**, not a number.
- `uri` must be a full `https://` address of a known API.
- `body` must be strict JSON if the request can be batched: no comments, no single quotes, not empty.

## Results

You get an ordered dictionary. `$results['users']` is the result of the request with the id `users`:

| Property | Meaning |
| --- | --- |
| `Result` | What `AzAPICall` would return. |
| `Outcome` | How it ended, see the next table. |
| `StatusCode` | Last HTTP status code. |
| `Error` | `StatusCode`, `Code`, `Message` and `Body` of the error. Empty after a success. |
| `Pages` | Number of pages in `Result`. |
| `Tries` | Number of attempts. A failed batch counts for every request in it. |
| `Via` | How it was sent last: `GraphBatch`, `ARMBatch` or `Single`. |

| `Outcome` | Meaning |
| --- | --- |
| `Success` | It worked. |
| `Returned` | A known error; `Result` is a text such as `Request_ResourceNotFound`. |
| `Skipped` | The status is listed in `skipOnErrorCode`. |
| `Failed` | An error. `Result` can hold the pages collected before it. |

With `listenOn = 'StatusCode'`, a 404 is a `Success` too: the `Result` is 404, and `Error` holds the answer.

## Examples

### Details for many objects

With `ContinueQuiet`, one error doesn't end the whole call. Check the `Outcome` of each request:

```powershell
$graph = $azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph
$requests = foreach ($spId in $servicePrincipalIds) {
    @{ id = "owners:$spId"; uri = "$graph/v1.0/servicePrincipals/$spId/owners?`$select=id,displayName" }
    @{ id = "memberOf:$spId"; uri = "$graph/v1.0/servicePrincipals/$spId/getMemberGroups"; method = 'POST'; body = '{"securityEnabledOnly":false}' }
}
$results = AzAPICallBatch -requests @($requests) -AzAPICallConfiguration $azAPICallConf -unhandledErrorAction ContinueQuiet -currentTask 'Service principal details'

foreach ($entry in $results.GetEnumerator()) {
    $item = $entry.Value
    switch ($item.Outcome) {
        'Success' { <# use $item.Result: the owners, or the group ids #> }
        'Returned' { <# for example 'Request_ResourceNotFound' for a deleted object #> }
        'Failed' { Write-Warning "$($entry.Key): $($item.StatusCode) $($item.Error.Code) $($item.Error.Message)" }
    }
}
```

### Azure resources

```powershell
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
$results.Values | Group-Object Via -NoElement      # how the requests were sent
```

### Very many requests

Split them over a few parallel runspaces. The runspaces share the configuration, so they also share tokens and waits:

```powershell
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

$results = [ordered]@{}   # not in the order of the input
foreach ($partial in $partialResults) {
    foreach ($entry in $partial.GetEnumerator()) { $results[$entry.Key] = $entry.Value }
}
```

Keep `-ThrottleLimit` low: each runspace sends up to 20 requests at a time. Import the module by its path, as here: an import by name can load another version if you have several.

## What is batched

| Request | Sent |
| --- | --- |
| Microsoft Graph `GET`, `v1.0` or `beta` | in a batch |
| Microsoft Graph `POST` that only reads: `getByIds`, `getMemberGroups`, `getMemberObjects`, `checkMemberGroups`, `checkMemberObjects` | in a batch |
| Azure Resource Manager `GET` | in a batch with `-enableARMBatch` |
| Azure Resource Graph query | in a batch with `-enableARMBatch` |
| Azure Resource Manager `POST` that only reads: `policyStates/latest/summarize`, `Microsoft.Management/getEntities`, `serviceGroups/{id}/listAncestors`, `Microsoft.Carbon/carbonEmissionReports` | in a batch with `-enableARMBatch` |
| **Everything that writes,** and all other requests | one by one |

- **Writes are never batched.** If a batch fails, its requests are sent again, and a write could then run twice. You can mix reads and writes in one call, but their order is not guaranteed.
- A request that would be **alone in its batch** is sent with `AzAPICall`. So are the last pages of a long list.
- `listenOn` with `Headers` or `Raw` is sent one by one.
- **Images and files** from Microsoft Graph: addresses with `$value` are sent one by one. For others, such as `applications/{id}/logo`, use `AzAPICall`; in a batch they come back base64-encoded.

## Azure Resource Manager

The batch endpoint of Azure Resource Manager is what the Azure portal uses, but Microsoft has **not documented** it. That's why you have to switch it on with `-enableARMBatch`.

- If batches fail twice in a row, AzAPICall stops using them in this session and sends the requests one by one.
- Addresses of one region, such as `https://westus.management.azure.com`, are not batched.
- Resource Graph queries don't get faster: the quota of 15 queries in 5 seconds sets the pace.
- `-maxBatchSize` can go up to 500, but more than 20 is usually slower.

## Errors

Each request has the same [waits and retries](errors-and-retries.md) as in `AzAPICall`. If a whole batch fails, its requests are sent one by one.

## Tracking

Every HTTP call with a batch is one record in `$azAPICallConf['arrayAPICallTracking']`; its `CurrentTask` starts with `AzAPICallBatch envelope:`. The requests inside are in `$azAPICallConf['arrayAPICallTrackingBatchItems']`, with the additional properties `BatchItemId`, `BatchRound`, `BatchUri` and `Via`.

For very large runs, switch the records of the single requests off:

```powershell
$azAPICallConf['arrayAPICallTrackingBatchItems'] = $null
```
