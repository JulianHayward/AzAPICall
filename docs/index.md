# AzAPICall

AzAPICall is a PowerShell module for calling Azure APIs. You write the request; it takes care of the rest:

- **Tokens:** gets them from your `Connect-AzAccount` session and renews them when they expire.
- **Throttling:** waits as long as the API asks. Parallel requests on the same quota wait too.
- **Retries:** repeats requests after temporary errors.
- **Pages:** collects all pages of a list.
- **Batches:** [AzAPICallBatch](azapicallbatch.md) sends many reads in a few HTTP calls.

It works with Azure Resource Manager, Azure Resource Graph, Microsoft Graph, Storage, Log Analytics, Azure Monitor and Azure Data Explorer. The [diagram](how-it-works.html) shows how a call runs.

## Before you start

- **PowerShell 7**, in a version that is still supported. Don't rely on Windows PowerShell 5.1.
- The module **Az.Accounts**.
- **Permissions** for each API you call. A role in Azure does not give you access to Microsoft Graph or to the data in Storage.

## Your first call

Install the module and sign in:

```powershell
Install-Module -Name AzAPICall -AllowPrerelease
Connect-AzAccount
```

> **2.1.0 is a preview for now.** Without `-AllowPrerelease` you get 1.4.2, which has no `AzAPICallBatch`.

Set up AzAPICall once per script. Every call needs the configuration that you get back:

```powershell
$azAPICallConf = initAzAPICall
```

List your subscriptions:

```powershell
$arm = $azAPICallConf['azAPIEndpointUrls'].ARM
$subscriptions = AzAPICall -uri "$arm/subscriptions?api-version=2020-01-01" -AzAPICallConfiguration $azAPICallConf
```

Get one subscription. For a single object, add `-listenOn Content`:

```powershell
$subscriptionId = $azAPICallConf['checkContext'].Subscription.Id
AzAPICall -uri "$arm/subscriptions/$($subscriptionId)?api-version=2020-01-01" -AzAPICallConfiguration $azAPICallConf -listenOn Content
```

List the groups in Microsoft Entra ID:

```powershell
$graph = $azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph
$groups = AzAPICall -uri "$graph/v1.0/groups" -AzAPICallConfiguration $azAPICallConf
```

The addresses in `$azAPICallConf['azAPIEndpointUrls']` fit the cloud you signed in to. You can also write the address yourself, for example `https://graph.microsoft.com/v1.0/groups`.

> **No subscription?** `initAzAPICall` expects one. If you only call Microsoft Graph, for example, use `initAzAPICall -SkipAzContextSubscriptionValidation $true`.

## What next

| You want to | Read |
| --- | --- |
| see how a call runs | [How it works](how-it-works.html) |
| know all parameters and endpoints | [AzAPICall](azapicall.md) |
| send many requests fast | [AzAPICallBatch](azapicallbatch.md) |
| understand waits, retries and missing results | [Errors and retries](errors-and-retries.md) |
| create, change or delete something | [Scripts that write](scripts-that-write.md) |
| run in Azure DevOps, or measure your calls | [Pipelines and tracking](pipelines-and-tracking.md) |

A longer script with parallel calls: [AzAPICallExample.ps1](https://github.com/JulianHayward/AzAPICall/blob/main/pwsh/AzAPICallExample.ps1). Coming from 1.4.2? See [what changed in 2.1.0](https://github.com/JulianHayward/AzAPICall/blob/main/CHANGE_SUMMARY_1.4.2-2.1.0.md).
