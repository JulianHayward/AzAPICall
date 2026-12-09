# Change summary: AzAPICall 1.4.2 → 2.1.0

2.1.0 is the first release after 1.4.2. Version 2.0.0 was not published on its own; its changes are part of this summary.

AzAPICall 2.1.0 is published first as a prerelease, currently `2.1.0-preview3`, on the PowerShell Gallery: `Install-Module -Name AzAPICall -AllowPrerelease`, or `-RequiredVersion '2.1.0-preview3' -AllowPrerelease` to pin it. If you tested a preview, see [Changes since 2.1.0-preview1](#changes-since-210-preview1) and [Changes since 2.1.0-preview2](#changes-since-210-preview2). Without `-AllowPrerelease`, `Install-Module` and `Update-Module` install 1.4.2.

- **Throttling:** `Retry-After` is honoured, throttled requests share their wait per quota (also across `ForEach-Object -Parallel` runspaces), and every call has a retry budget.
- **New `AzAPICallBatch`:** many requests in one call, sent as Microsoft Graph `$batch` and, opt-in, ARM `/batch` envelopes.
- **New endpoint `MonitorMetrics`:** the Azure Monitor metrics batch API.
- **Fixes**, including Storage `NextMarker` paging. All backlog items of 1.4.2 are resolved.

It is a major version because the error handler (RuleSet) contract changed and some return shapes changed. See [Breaking changes](#breaking-changes).

## Breaking changes

- **Custom RuleSets (`initAzAPICall -AzAPICallCustomRuleSet`) written for 1.x need changes.** The built-in error handler no longer sleeps or requests tokens itself; `AzAPICall` does:
  - Return `@{ action = 'retry'; retryAfterSeconds = <n> }` instead of calling `Start-Sleep`. Add `throttled = $true` for throttling responses so the wait is shared and counted against the throttle budget.
  - Return `@{ action = 'refreshToken'; retryAfterSeconds = <n> }` instead of calling `createBearerToken`. Optional `tokenRefreshLimit` overrides `maxTokenRefresh`.
  - Use `$retryState.AuthorizationFailed` instead of `$script:retryAuthorizationFailedCounter`.
  - The handler can read `$retryAfterSeconds` (wait requested by the server, or `$null`) and `$throttleSettings`.
  - The handler contract is documented in CONTRIBUTING, "Error handler contract".
- **Storage listings with more than one page:** `-listenOn Content` (and `Raw`) now returns one element per page, where 1.4.2 returned the first page only. See [Storage `NextMarker` pagination](#fixes).
- **Writes that get no answer are not repeated:** a `PUT`, `PATCH`, `DELETE` or writing `POST` without an HTTP response ends after one request; see "Requests without an HTTP response" under [Fixes](#fixes). The same goes for a `POST` that only reads but that AzAPICall does not know as a read (see [What counts as a read](docs/errors-and-retries.md#what-counts-as-a-read)).
- **API call tracking:** `RetryAuthorizationFailedCounter` shows the count of the current call, not the module-wide count.

## Throttling and retries

- **Honours `Retry-After`:** throttled requests wait as long as the API asks instead of an estimated 20 seconds or more.
  - The wait is read from `Retry-After` (seconds or HTTP date) and from the Cost Management `*-retry-after` headers (the largest wins). For Azure Resource Graph it is read from `x-ms-user-quota-resets-after`.
  - Without such a header, the 1.x estimate still applies.
  - Measured with Azure Resource Graph, which asked for 1 to 5 seconds per throttled query: 40 queries in parallel took 42 s with 1.4.2 (20 × 20 s waits), and about 12 s when the server's wait is used.
- **Shared wait per quota:** a throttled request publishes its wait in `$azAPICallConf['throttleState']`. Other requests on the same quota, including `ForEach-Object -Parallel` runspaces sharing the configuration, wait instead of being throttled too. The scopes are:
  - ARM: per subscription (or tenant) and per read, write or delete. Policy compliance summaries (`POST .../policyStates/latest/summarize`) count as reads, as ARM counts them (measured live).
  - Azure Resource Graph.
  - Cost Management query.
  - Microsoft Graph: per first path segment.
  - Other endpoints: per host.
- **Request timeout (opt-in):** `$azAPICallConf['requestSettings'].timeoutSeconds` ends requests that hang. Off by default. See [Set a time limit](docs/errors-and-retries.md#set-a-time-limit).
- **5xx responses** that are retried as transient errors wait at least as long as `Retry-After` asks (up to `maxWaitSeconds`, 300 seconds by default), also without a body or with a body that is not JSON. A few error codes with a rule of their own keep that rule's wait.
- **HTTP 529** (overloaded) is handled as throttling for every endpoint, with exponential waits (2, 4, 8, 16, 32, then 60 seconds) unless the answer carries `Retry-After`.
- **Throttle budget per request:** `maxThrottleRetries` (consecutive retries; unlimited by default, as before) and `maxThrottleWaitSeconds` (total wait until the request succeeds; default 1800). Both start again after every successful response, so each page of a long list has the full budget. In 1.4.2 a permanently throttled request retried forever.
- **New settings** in `$azAPICallConf['throttleSettings']`, created by `initAzAPICall`: `honourRetryAfter`, `shareCooldown`, `maxWaitSeconds`, `jitterMilliseconds`, `maxThrottleRetries`, `maxThrottleWaitSeconds`, `maxTokenRefresh`. See [Throttling](docs/errors-and-retries.md#throttling).

## New: AzAPICallBatch

`AzAPICallBatch` runs many requests in one call and returns, for every request, what `AzAPICall` would return for it. See [AzAPICallBatch](docs/azapicallbatch.md).

- **Microsoft Graph:** `GET` requests to `v1.0` and `beta` travel in [JSON batch](https://learn.microsoft.com/en-us/graph/json-batching) envelopes of up to 20 requests, one API version per envelope.
  - The read-only actions `getByIds`, `getMemberGroups`, `getMemberObjects`, `checkMemberGroups` and `checkMemberObjects` travel in envelopes too. They are `POST` requests with a body, which is embedded in the envelope as is.
- **Writes are never batched:** every `POST` not listed here, and every `PUT`, `PATCH` and `DELETE`, is sent exactly once with `AzAPICall`, never in an envelope. So falling back to single calls after a failed envelope cannot run a write twice.
- **Azure Resource Manager (opt-in, `-enableARMBatch`):** these requests to the global ARM host travel in ARM `/batch` envelopes:
  - `GET` requests and Azure Resource Graph queries.
  - The read-only `POST` actions `policyStates/latest/summarize` (any scope), `Microsoft.Management/getEntities`, `serviceGroups/{id}/listAncestors` and `Microsoft.Carbon/carbonEmissionReports`.

  The Azure portal uses ARM `/batch`, but it is **not a documented API**:
  - Only the configured global host is used; regional hosts would make ARM reject the whole envelope.
  - Asynchronous results (`202`, more than 20 requests per envelope) are polled.
  - Two failed envelopes in a row switch ARM batching off for the session (`$azAPICallConf['batchState']`). This includes the ARM requests of the running call that were not sent yet.
- **Everything else is sent with `AzAPICall`:**
  - other endpoints
  - `listenOn Headers` and `Raw`
  - Microsoft Graph raw content such as `.../photo/$value`, which `$batch` would return base64-encoded
  - a request that is the only one of its envelope type in a round; the next page of an Azure Resource Graph query is the exception and stays in an envelope
- **Requests:** `id` must be a unique string, because the result is indexed by it. A body must be strict JSON (RFC 8259: no comments, no single quotes) only when the request can travel in an envelope.
- **Envelope requests have their own task name** (`AzAPICallBatch envelope: ...`). Error rules keyed on the caller's `-currentTask` (for example `Getting Resource Properties*`) therefore do not apply to the envelope itself.
- **Per request, the same behaviour as `AzAPICall`:** output shape, paging (next pages of several lists travel together), error rules, `Retry-After`, shared waits per quota, retry budgets, token refresh, `skipOnErrorCode`, `listenOn StatusCode` and `unhandledErrorAction`.
  - With `Stop` (default), the first unhandled error throws.
  - With `Continue` or `ContinueQuiet`, each result carries `Outcome` and `Error`; an exception inside `AzAPICall` ends only its own request.
    - `Outcome` is `Success`, `Returned`, `Skipped` or `Failed`, also for requests sent with `AzAPICall`.
    - `Error` is empty when the request succeeded with a 2xx answer. It is filled when the request ended `Returned`, `Skipped` or `Failed`, and for a non-2xx status also under `listenOn StatusCode`.
  - Requests to a host AzAPICall does not know are rejected during validation, before anything is sent.
- **Resilience:** the requests of a failed envelope are sent one by one; with `-noFallback` they end as unhandled errors instead. Requests missing from a response twice are sent one by one.
- **Azure Resource Graph pacing:** at most 15 queries per round (`batchState.ARGQueriesPerRound`). When the per-user quota is used up, the next round waits for its reset.
- **Tracking:** each envelope is one record in `arrayAPICallTracking`; each request inside an envelope adds a record to the new `arrayAPICallTrackingBatchItems`.

Measured live (read-only requests, results identical to one `AzAPICall` per request):

| Requests | One `AzAPICall` each | `AzAPICallBatch` |
| --- | --- | --- |
| 48 Microsoft Graph requests (lists, counts, single objects, errors) | 9.3 s, 66 HTTP calls | 3.6 s, 18 HTTP calls |
| 50 Microsoft Graph read-only actions (`getMemberGroups`, `checkMemberGroups`, `getMemberObjects`, `getByIds`, errors) | 7.8 s, 50 HTTP calls | 1.4 s, 4 HTTP calls |
| 55 ARM requests over 17 subscriptions (`-enableARMBatch`) | 21.1 s, 55 HTTP calls | 3.5 s, 4 HTTP calls |
| 77 ARM read-only actions (`summarize` for 17 subscriptions and 55 management groups, `getEntities`, `listAncestors`, Carbon; `-enableARMBatch`) | 110.9 s, 77 HTTP calls | 24.9 s, 4 HTTP calls |
| 42 Azure Resource Graph queries (`-enableARMBatch`) | 25.5 s, 58 HTTP calls | 25.3 s, 16 HTTP calls (the Resource Graph quota sets the pace) |

Batching saves HTTP round trips, not quota: every request inside an envelope counts against the service's limits. When running `AzAPICallBatch` in `ForEach-Object -Parallel`, lower `-ThrottleLimit` accordingly.

## New: Azure Monitor metrics batch API

- **Endpoint `MonitorMetrics`:** `POST https://<region>.metrics.monitor.azure.com/subscriptions/<id>/metrics:getBatch` reads metrics for up to 50 resources per call (one subscription, region and resource type). The token audience is `https://metrics.monitor.azure.com`. See [Azure Monitor metrics batch](docs/azapicall.md#azure-monitor-metrics-batch).
- Use `-listenOn Content`: the answer's top-level array is `values`, which the default `Value` mode does not return. There is no paging.
- **AzureCloud only:** the hosts and token audiences of other clouds are not documented. In other clouds `$azAPICallConf['azAPIEndpointUrls'].MonitorMetrics` is missing; callers can check for it and fall back to the per-resource ARM metrics call.

## Fixes

- **Storage `NextMarker` pagination (backlog finding 5):** Storage XML listings stopped after the first page.
  - `AzAPICall` now sets the `marker` query parameter. It is URL-encoded once and replaces an existing one; other parameters are kept.
  - It continues until `NextMarker` is empty, also across pages without entries.
  - A marker that repeats the current one ends the call per `unhandledErrorAction` instead of looping.
  - **Changed return shape:** for a listing with more than one page, `-listenOn Content` (and `Raw`) now returns one element per page, as an array.
    - Code that follows `NextMarker` itself should remove that loop, or pass `-noPaging`.
    - Code that casts the result to one `[xml]` document must handle one document per page, for example a container list with more than 5,000 containers.
- **Requests without an HTTP response** (the connection was closed, the answer was cut off, the request timed out): 1.4.2 sent such a request up to 7 times, also a write, which could then run more than once. When the answer was cut off or the request timed out, it sent the request once and returned an empty result without an error.
  - A read is now sent again (up to 7 requests in all), then ends per `unhandledErrorAction`.
  - A write is sent once and ends per `unhandledErrorAction`, because the service may have carried it out. It is sent again only if it cannot have reached the service (name not resolved, no connection; recognised on PowerShell 7.4 and later).
  - A URI that cannot be parsed (for example with an empty host, `https://.metrics.monitor.azure.com/...`) is not retried. `AzAPICall` throws "Error - check uri" at once, as it does for a URI that does not start with `https://`, whatever `unhandledErrorAction` is.
  - `AzAPICallBatch` rejects such a request during validation, before anything is sent.
- **Writes do not follow a next page link:** AzAPICall no longer follows a `nextLink` in the answer to a `PUT`, `PATCH` or `DELETE`.
- **Writes do not follow a redirect:** a write answered 3xx now ends per `unhandledErrorAction`. Reads still follow redirects.
- **A write answered with a 2xx status above 204** (for example 207) was taken for an error and sent 6 times; it now counts as a success.
- **503 and 504 with an unknown error code are retried for reads:** a 503 or 504 whose JSON error body no rule handled was an unhandled error. It is now retried like a 500, after all other rules had their turn, but only for reads:
  - `GET` and `HEAD`
  - the `POST`s that only read: Azure Resource Graph queries, Cost Management, Log Analytics and Kusto queries, the Microsoft Graph and ARM read-only actions, and `metrics:getBatch`
  - the envelopes of `AzAPICallBatch`

  Such a write is not retried, because it could run twice if sent again (for example a Logs Ingestion `POST`). Unchanged from 1.4.2: errors without a body, errors with a body that is not JSON, errors with a JSON body that has no code and no message (for example `{}`), and 5xx answers whose error code names a transient server error (for example `ServiceUnavailable`, `GatewayTimeout`) are retried for any method, writes included.
- **429 and 529 are throttling, whatever the body says** (only an authorization or token error code in the body, such as `AuthorizationFailed`, takes its own rule). The cases below are now handled by the throttle rule, in `AzAPICall` and for batch items: `Retry-After` is honoured, the wait is shared on the quota, and the throttle budget applies.
  - **A body that is not JSON** (for example a gateway's HTML page) took the unexpected-error path, with short waits, `Retry-After` ignored, and the call ending after 7 requests.
  - **A body code that means a transient server error** (for example Microsoft Graph answering 429 with `UnknownError`; also `ServiceUnavailable`, `InternalServerError` and the like) was retried as a 5xx error. The wait was not shared with other requests on the same quota, and the throttle budget did not apply.
  - **A Policy compliance summary** (`POST .../policyStates/latest/summarize`) answered 429 or 529 without an error code returned `ResponseTooLarge` at once, the value that means "skip this scope", for a request that was only throttled.
  - **Tasks named `getTenantId for subscriptionId '*'`** returned `unexpected` for a 429 with a code such as `TooManyRequests`, instead of waiting.
- **Security - stricter URI checks:** `AzAPICall` and `AzAPICallBatch` check the host of a URI more strictly before they send a token to it. Azure addresses work as before.
- **Security - stricter checks of next page links:** a link must stay on the host of the request (Azure Resource Manager: also its regional hosts), and for a `POST` also on the same path or the same kind of query. Any other link ends the call per `unhandledErrorAction`. `AzAPICallBatch` applies the same check.
- **Security - cleaned log text:** control and invisible characters are removed from log messages, pipeline logging commands in them have no effect, and further lines of a message are indented.
- **Security - no bearer token in the debug stream:** with the common parameter `-Debug`, or `$DebugPreference = 'Continue'`, the request was printed, including its token.
- **Security - the bearer token is no longer kept in the API call tracking:** for a request that failed, `arrayAPICallTracking` kept the exception (`RawException`) with the request it was thrown for, including its `Authorization` header. Exporting the tracking (for example with `ConvertTo-Json`, as shown in the README) wrote the live token. The header is now removed before the exception is stored; the rest of `RawException` is unchanged.
- **Errors of `Getting Resource Properties*` tasks get the normal handling:** a rule for this task name (used by AzGovViz) returned `ResourceOrResourcegroupNotFound` for `ResourceGroupNotFound` and `ResourceNotFound`. It also kept every other error away from the rules after it:
  - a 429 was not waited for
  - `AuthorizationFailed` and `InsufficientPermissions` were not retried
  - an error without a body was not retried

  Such requests ended as unhandled errors (with `Stop`, the call threw). These errors are now handled as for any other task. 5xx errors and expired tokens were not affected, because their rules come first.
- **Token log lines no longer end up in results:** with `initAzAPICall -WriteMethod Output`, the log lines of `createBearerToken` ("+Processing new bearer token request ...") were written to the output stream. They became part of the value `AzAPICall` returned when a token was requested during the call. They are now written as warnings, like `AzAPICall`'s other log lines.
- **Per-call `AuthorizationFailed` budget (backlog finding 8):** the retry count was module-scoped and not reset after a call recovered, so later calls received fewer than 5 retries. Each call now has its own count.
- **Bounded token refresh (backlog finding 3):** expired or invalid tokens are refreshed at most `maxTokenRefresh` (2) consecutive times per call. The budget resets after a successful response.
  - Before, a token the API kept rejecting caused an endless refresh loop.
  - The Storage "token is expired" path is bounded the same way.
  - Kusto 401 keeps its limit of 7.
- **Kusto token refresh (backlog finding 9):** generic token errors on Kusto now refresh the token of the target cluster.
- **OIDC token exchange uses POST (backlog finding 1):** the GitHub Actions and Azure DevOps fallback sent the token request as GET.
- **Security - no secrets kept from a failed OIDC request:** when a request of the GitHub Actions or Azure DevOps fallback failed, the error in `$Error` kept the request, including its `Authorization` header (`ACTIONS_ID_TOKEN_REQUEST_TOKEN` or `SYSTEM_ACCESSTOKEN`). The header is now removed. The body (with the client assertion) can no longer be read from the request at that point. Each of these requests is tried up to 3 times on a temporary failure (no answer, 408, 429, 5xx); then it ends with a clear error message, also for the GitHub token, where the call used to go on without a token.
- **A user who may not read its own object:** `initAzAPICall` stopped when Microsoft Graph denied `GET /me`. The rule meant for this case never matched, because the task names differed. The user type is now `unknown`; an answer that is no user object also gives `unknown`.
- **No stale state between attempts:** status, error body and exception are reset for each attempt. A 401 followed by a 503 with an empty body no longer triggers a second token refresh.
- **A denied access test ends at once:** with `-validateAccess`, a 403 returns `failed` after one request, whatever its error code and also when its body is not JSON. Microsoft Graph answers some denied requests with the code `UnknownError`, which was retried 15 times (2 minutes). Calls without `-validateAccess` still retry that code.
- **A Policy compliance summary** (`policyStates/latest/summarize`) that times out, or fails with a 503 or 504 without a body or without an error code in its JSON body, is tried twice more before it counts as `ResponseTooLarge`. Closed connections and bodies that are not JSON are retried as for any other read (7 requests in all) and then end per `unhandledErrorAction`.
- **Security - request bodies are kept out of the log:** from the fourth try on, and in the task name of a call without `-currentTask`, the whole body was logged, which could be megabytes and hold secrets. Now only the length of a write's body is logged, and the first 200 characters of a read's body (a query). With `DebugAzAPICall` the whole body is still logged.
- **An expired Storage token is renewed on PowerShell 7.4 and later:** it was not recognised there, so every Storage request failed after 7 tries.
- Removes a leftover `Write-Host` that printed the error body of `OperationNotAllowed` throttling responses.
- **Smaller fixes** (all also in 1.4.2, except where noted):
  - A request answered "The offer MS-AZR-0110P is not supported" was retried for ever; it now ends after 16 requests, per `unhandledErrorAction`.
  - A repeated `nextLink` written with the default port (`https://management.azure.com:443/...`) was not recognised as repeated, and `:443` was also removed from the path and query; it is now removed from the host part only, before the comparison. A URI or link with `:443` after a known host is accepted (ARM writes it in some links).
  - `-listenOn StatusCode` returned `0` for a request that got no HTTP response (for example a TLS or connection error); such a request is now retried and then ends per `unhandledErrorAction`.
  - With OIDC (GitHub Actions, Azure DevOps), a Kusto token from the fallback token request was stored under the wrong key and not found for the cluster.
  - With `initAzAPICall -WriteMethod Output`, the log lines of the subscription and ARM location checks became part of the returned configuration.
  - An endpoint suffix that is missing from the configuration matched every host; for clouds without a Logs Ingestion endpoint, `MonitorIngest` is no longer set to the incomplete suffix `.ingest.`.
  - An Azure Resource Graph answer in table format (`resultFormat` `table`) or without `data` ended `-listenOn Content` with an exception.
  - Storage answers that end the call (`AuthorizationPermissionDenied`, `AuthorizationPermissionMismatch`, `AuthorizationFailure`, `ResourceUnavailable`, and the token refresh budget of 2.x exhausted) were missing from `arrayAPICallTracking`.
  - `-consistencyLevel` replaced the request headers, so a regional ARM or Kusto request was sent without its token.
  - A Kusto URI with a query right after the host (`https://<cluster>?...`) requested a token for the wrong audience.
  - `HEAD` answered 404 waited 7 seconds before it ended.
  - A denial by a deny assignment (`DenyAssignmentAuthorizationFailed`) was retried 5 times like a missing role; it is not retried any more.
  - `initAzAPICall` starts about 3 seconds faster, and finds the Az.Accounts version also when the module was installed with PSResourceGet.
  - `TimeStamp` in the API call tracking had minutes and seconds where its milliseconds should be; it now always has 17 digits.
  - A missing endpoint in the Az context ended `initAzAPICall` with a parameter error instead of the intended message, and `getJWTDetails` did not recognise a token that is not a JWT.

All items of the 1.4.2 backlog (`CHANGE_SUMMARY_1.4.1-1.4.2.md`) are resolved.

## Internal changes

- **The built-in error handler never sleeps:** it returns all waits to the caller, so `AzAPICallBatch` can apply them per request.
- **Internal helper functions travel with the configuration:**
  - Response shaping, next-page detection, `Retry-After` parsing, throttle scopes and the shared cool-down are separate internal functions. Both `AzAPICall` and `AzAPICallBatch` use them.
  - `initAzAPICall` stores their texts in `$azAPICallConf['AzAPICallInternalFunctions']`. Runspaces that only define the function texts from `getAzAPICallFunctions` therefore keep working.
  - See CONTRIBUTING, "Internal helper functions".
- `initAzAPICall` creates new configuration keys: `throttleSettings`, `requestSettings`, `throttleState`, `AzAPICallInternalFunctions`, `arrayAPICallTrackingBatchItems` and `batchState`.

## Compatibility

- **`getAzAPICallFunctions`** returns a fifth key, `funcAzAPICallBatch`.
- **Use a configuration created by `initAzAPICall` 2.1.0.** In a runspace that only has the function texts, `AzAPICall` 2.1.0 needs a 2.1.0 configuration; otherwise it stops with "AzAPICall internal functions are missing".
- **Other behaviour of `AzAPICall` is unchanged from 1.4.2:** only the throttling changes, the fixes and the breaking changes above differ. This was checked offline against recorded 1.4.2 and 2.0.0 results and further scenarios.

## Known limitations

- ARM `/batch` is unverified in sovereign clouds (the circuit breaker falls back to single calls).
- The shape of throttled Microsoft Graph batch items is taken from the documentation; it was not observed live.
- Microsoft Graph raw content is recognised by the `$value` segment only. Stream properties read without it (for example `applications/{id}/logo`) travel in `$batch` and come back base64-encoded; send such requests with `AzAPICall`.
- A Microsoft Graph batch item answered with a redirect (3xx; documented for some file and report downloads) is treated as an error and retried; send such requests with `AzAPICall`.
- Small differences from one `AzAPICall` per request:
  - A batch item whose error body is not JSON is not retried as an unexpected error when it uses `listenOn StatusCode` or `skipOnErrorCode`.
  - Retry budgets start again when `AzAPICall` finishes a request, so the request can be sent once more than the budget allows.
- The ARM `/batch` failure counter in `batchState` is not updated atomically across runspaces; the circuit breaker may switch off one envelope later.
- On PowerShell versions older than 7.4, characters outside ASCII in batched URLs (for example in a `$filter`) may be sent wrongly encoded; not tested.

## Other changes

- Updates the version from **1.4.2 to 2.1.0**.
- The documentation moved from the README to its own [site](https://julianhayward.github.io/AzAPICall/), with a [diagram](https://julianhayward.github.io/AzAPICall/how-it-works.html) of how a call runs.

## Changes since 2.1.0-preview1

For testers of the first preview. The sections above describe what changed since 1.4.2.

- A write that gets no HTTP response is sent once; `preview1` sent it up to 7 times.
- A write answered with a 2xx status above 204 is not sent again, and a `PUT`, `PATCH` or `DELETE` does not follow a next page link.
- With `-validateAccess`, a 403 is not retried. A denial by a deny assignment is not retried. A Policy compliance summary is tried again after a time-out, and on a 503 or 504 without an error code.
- New, off by default: a request timeout.
- Security: stricter checks of URIs and next page links, no redirects for writes, cleaned log text, and no bearer token in the debug stream. See the "Security" entries under [Fixes](#fixes).
- An expired Storage token is renewed on PowerShell 7.4 and later.
- Request bodies are kept out of the log, tracking timestamps have milliseconds, and `initAzAPICall` starts faster.
- `AzAPICallBatch`: after an envelope found a quota throttled or the token expired, the requests concerned in later envelopes wait; `preview1` still sent them in the same round.
- `throttleSettings.maxWaitSeconds = 0` means no limit; in `preview1`, a throttled request was then retried without a wait, for ever.

## Changes since 2.1.0-preview2

For testers of `preview2`.

- A failed request of the OIDC fallback (GitHub Actions, Azure DevOps) no longer keeps its token in `$Error`. See [Fixes](#fixes).
- `initAzAPICall` no longer stops for a user who may not read its own object in Microsoft Graph; the user type is then `unknown`.
- The requests of the OIDC fallback are tried up to 3 times on a temporary failure.
- `AzAPICallBatch`: stricter checks of ARM `/batch` results.
- The `Authorization` header is also removed from errors without an HTTP answer when `Set-StrictMode` is on.
