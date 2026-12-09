# AzAPICall

`AzAPICall` sends one request and returns the result, with all pages of a list.

```powershell
AzAPICall -uri "https://management.azure.com/subscriptions?api-version=2020-01-01" -AzAPICallConfiguration $azAPICallConf
```

## Parameters

| Parameter | Type | Meaning |
| --- | --- | --- |
| `uri` | `string` | **Required.** Full https address of the request. |
| `AzAPICallConfiguration` | `object` | **Required.** What `initAzAPICall` returned. |
| `method` | `string` | `GET` (default), `POST`, `PUT`, `PATCH`, `DELETE`, … |
| `body` | `string` | Body of the request. |
| `listenOn` | `string` | Which part of the answer you want, see [below](#choose-what-you-get-back). Default: `Value`. |
| `noPaging` | `switch` | Get the first page only. |
| `unhandledErrorAction` | `string` | `Stop` (default) throws an error. `Continue` and `ContinueQuiet` return what was collected so far, see [Errors and retries](errors-and-retries.md#incomplete-results). |
| `skipOnErrorCode` | `int32[]` | HTTP status codes that are no problem for you, for example `-skipOnErrorCode 400,409` when you add a user who may already be a member of the group. |
| `validateAccess` | `switch` | Only test whether you have access. Returns `failed` if you don't. Reads the first page only. |
| `consistencyLevel` | `string` | `eventual` for [advanced Microsoft Graph queries](https://learn.microsoft.com/en-us/graph/aad-advanced-queries). |
| `currentTask` | `string` | Your name for the request. It appears in messages and in the [tracking](pipelines-and-tracking.md#tracking). |
| `saResourceGroupName` | `string` | Storage only: resource group of the storage account, for the message when access is denied. |
| `caller` | `string` | Not used at the moment. |

## Choose what you get back

| `-listenOn` | You get | Use it for |
| --- | --- | --- |
| `Value` (default) | what is in the `value` property of the answer | lists |
| `Content` | the whole answer | single objects, Resource Graph, Storage |
| `ContentProperties` | the whole answer, but only if it has rows (`properties.rows`) | Cost Management queries |
| `StatusCode` | the HTTP status code | checking whether something exists |
| `Headers` | the response headers | limits and request ids, for example |
| `Raw` | the complete web response: status, headers and content | following a long operation |

Rule of thumb: for a list, use the default; for one object, use `Content`.

## Lists and pages

AzAPICall fetches all pages of a list by itself. Each API decides how long a page is. Longer pages mean fewer calls, so ask for them where you can.

**Microsoft Graph:** up to 999 groups per page with `$top`. In double quotes, put a backtick before the dollar sign:

```powershell
AzAPICall -uri "$($azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph)/v1.0/groups?`$top=999" -AzAPICallConfiguration $azAPICallConf
```

**Azure Resource Graph:** 100 rows per page by default, at most 1,000. Set it in the body:

```powershell
$body = @{
    query   = 'Resources | project id, name, type | order by id asc'
    options = @{ '$top' = 1000; resultFormat = 'objectArray' }
} | ConvertTo-Json -Depth 10
AzAPICall -uri "$($azAPICallConf['azAPIEndpointUrls'].ARM)/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01" -method POST -body $body -listenOn Content -AzAPICallConfiguration $azAPICallConf
```

Some Resource Graph queries can't be paged; see [working with large data sets](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data).

**Good to know:** pages are followed for `GET` and `POST` only. A link to the next page must stay on the host of the request (Azure Resource Manager: also its regional hosts). For a `POST`, it must also stay on the same path or lead to the same kind of query. Any other link ends the call as an error.

## Endpoints

| API | Address in the public cloud | Variable |
| --- | --- | --- |
| [Microsoft Graph](https://learn.microsoft.com/en-us/graph/api/overview) | `https://graph.microsoft.com` | `$azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph` |
| [Azure Resource Manager](https://learn.microsoft.com/en-us/rest/api/resources/) | `https://management.azure.com` | `$azAPICallConf['azAPIEndpointUrls'].ARM` |
| … in one region | `https://westus.management.azure.com` | `$azAPICallConf['azAPIEndpointUrls'].ARMwestus` |
| [Log Analytics](https://learn.microsoft.com/en-us/rest/api/loganalytics/) | `https://api.loganalytics.io/v1` | `$azAPICallConf['azAPIEndpointUrls'].LogAnalytics` |
| [Storage (blob)](https://learn.microsoft.com/en-us/rest/api/storageservices/) | `https://<account>.blob.core.windows.net` or `https://<account>.blob.storage.azure.net` | |
| [Azure Data Explorer (Kusto)](https://learn.microsoft.com/en-us/kusto/api/rest/) | `https://<cluster>.<region>.kusto.windows.net` | `$azAPICallConf['azAPIEndpointUrls'].Kusto` (ending only) |
| [Azure Monitor: ingestion](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview#rest-api-call) | `https://<endpoint>.ingest.monitor.azure.com` | `$azAPICallConf['azAPIEndpointUrls'].MonitorIngest` (ending only) |
| [Azure Monitor: metrics batch](https://learn.microsoft.com/en-us/rest/api/monitor/metrics-batch/batch) | `https://<region>.metrics.monitor.azure.com` | `$azAPICallConf['azAPIEndpointUrls'].MonitorMetrics` (ending only) |

### Storage

The answers are XML. Use `-listenOn Content` for the text, or `-listenOn Raw` for the web response. A list with several pages gives one XML text per page. To follow `NextMarker` yourself, add `-noPaging`.

### Azure Monitor metrics batch

`POST https://<region>.metrics.monitor.azure.com/subscriptions/<id>/metrics:getBatch?...` with a body such as `{"resourceids":[...]}`: up to 50 resources of one subscription, region and type. Use `-listenOn Content`. Public cloud only.

### Azure Data Explorer

Works with clusters that end in `.kusto.windows.net`, not with those of other clouds. AzAPICall finds the right token by the address of the cluster.

### Azure Monitor ingestion

Use the full address that Azure shows for your endpoint. Works in the public cloud, Azure Government and Azure China.

### Key Vault

Not supported yet. You can get a token for Key Vault with `createBearerToken`, but AzAPICall does not send requests to a vault.

## initAzAPICall

Run it once, after `Connect-AzAccount`. It checks your sign-in and finds the endpoints of your cloud.

```powershell
$parameters = @{
    TenantId4AzContext       = '<tenant id>'
    SubscriptionId4AzContext = '<subscription id>'
}
$azAPICallConf = initAzAPICall @parameters
```

| Parameter | Type | Meaning |
| --- | --- | --- |
| `TenantId4AzContext` | `string` | Switch to this tenant. |
| `SubscriptionId4AzContext` | `string` | Switch to this subscription. |
| `SkipAzContextSubscriptionValidation` | `bool` | Don't expect a subscription. Use it when you have none, or no permissions on Azure resources, and call other APIs only. |
| `DebugAzAPICall` | `bool` | Show debug output. |
| `WriteMethod` | `string` | Where messages go: `Debug`, `Error`, `Host` (default), `Information`, `Output`, `Progress`, `Verbose` or `Warning`. |
| `DebugWriteMethod` | `string` | The same for debug output. |
| `GitHubRepository` | `string` | For tools built on AzAPICall: the repository named in "Please report at …" messages. |
| `AzAPICallCustomRuleSet` | `object` | Your own error rules. Experimental. |

## Other functions

| Function | What it does |
| --- | --- |
| [`AzAPICallBatch`](azapicallbatch.md) | Runs many requests in one call. |
| `createBearerToken` | Gets a token without sending a request, see below. |
| `getAzAPICallFunctions` | Returns the code of the functions, for parallel runspaces. Importing the module there is simpler. |
| `getAzAPICallRuleSet` | Returns the code of the built-in error rules. |

Get a token for your own requests. It is a secret, so don't write it to the output or a log:

```powershell
createBearerToken -AzAPICallConfiguration $azAPICallConf -targetEndPoint 'Storage'
$token = $azAPICallConf['htBearerAccessToken'].Storage
```

> **Don't export the configuration.** `$azAPICallConf` holds every token it has requested. Writing it out as a whole, for example with `ConvertTo-Json` or `Export-Clixml`, or into a log, writes the tokens too.

For Azure Data Explorer, also pass the cluster: `-targetEndPoint Kusto -TargetCluster 'https://<cluster>.<region>.kusto.windows.net'`.
