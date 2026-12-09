# AzAPICall

[![PowerShell Gallery Version (including pre-releases)](https://img.shields.io/powershellgallery/v/AzAPICall?include_prereleases&label=PowerShell%20Gallery)](https://www.powershellgallery.com/packages/AzAPICall)

AzAPICall is a PowerShell module for calling Azure APIs. You write the request; it takes care of the rest:

- **Tokens:** gets them from your `Connect-AzAccount` session and renews them when they expire.
- **Throttling:** waits as long as the API asks. Parallel requests on the same quota wait too.
- **Retries:** repeats requests after temporary errors.
- **Pages:** collects all pages of a list.
- **Batches:** sends many reads in a few HTTP calls.

It works with Azure Resource Manager, Azure Resource Graph, Microsoft Graph, Storage, Log Analytics, Azure Monitor and Azure Data Explorer.

**📖 [Documentation](https://julianhayward.github.io/AzAPICall/)** · **[How it works (diagram)](https://julianhayward.github.io/AzAPICall/how-it-works.html)** · **[What changed in 2.1.0](CHANGE_SUMMARY_1.4.2-2.1.0.md)**

## Quick start

You need PowerShell 7, the module Az.Accounts, and permissions for the API you call.

> **2.1.0 is a preview for now.** Without `-AllowPrerelease` you get 1.4.2, which has no `AzAPICallBatch`.

```powershell
Install-Module -Name AzAPICall -AllowPrerelease
Connect-AzAccount

# set up once per script
$azAPICallConf = initAzAPICall
$arm = $azAPICallConf['azAPIEndpointUrls'].ARM
$graph = $azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph

# a list: all subscriptions
AzAPICall -uri "$arm/subscriptions?api-version=2020-01-01" -AzAPICallConfiguration $azAPICallConf

# one object: add -listenOn Content
AzAPICall -uri "$graph/v1.0/organization/$($azAPICallConf['checkContext'].Tenant.Id)" -listenOn Content -AzAPICallConfiguration $azAPICallConf

# many requests in one call
$results = AzAPICallBatch -AzAPICallConfiguration $azAPICallConf -requests @(
    @{ id = 'users'; uri = "$graph/v1.0/users?`$select=id,displayName" }
    @{ id = 'groups'; uri = "$graph/v1.0/groups?`$select=id,displayName" }
)
$results['users'].Result
```

## Documentation

| You want to | Read |
| --- | --- |
| make your first call | [Start](docs/index.md) |
| know all parameters and endpoints | [AzAPICall](docs/azapicall.md) |
| send many requests fast | [AzAPICallBatch](docs/azapicallbatch.md) |
| understand waits, retries and missing results | [Errors and retries](docs/errors-and-retries.md) |
| create, change or delete something | [Scripts that write](docs/scripts-that-write.md) |
| run in Azure DevOps, or measure your calls | [Pipelines and tracking](docs/pipelines-and-tracking.md) |

A longer script with parallel calls: [AzAPICallExample.ps1](pwsh/AzAPICallExample.ps1)

## Contribute

Your contribution is welcome: see the [contribution guide](CONTRIBUTING.md). Found a bug? Please open an [issue](https://github.com/JulianHayward/AzAPICall/issues). Report a suspected security vulnerability privately instead: see the [security policy](SECURITY.md).

Thanks to the awesome contributors:

- Brooks Vaugn
- Kai Schulz
- Simon Wahlin
- Tim Stock
- Tim Wanierke
- Claudine