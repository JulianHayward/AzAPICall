# Change summary: AzAPICall 2.0.0 → 2.1.0

2.1.0 adds `AzAPICallBatch` and completes the backlog from 1.4.2. AzAPICallBeta 2.1.0 has the same content (it was 1.3.3.2).

## New: AzAPICallBatch

`AzAPICallBatch` runs many requests in one call and returns, for every request, what `AzAPICall` would return for it. See README, "AzAPICallBatch".

- **Microsoft Graph:** `GET` requests to `v1.0` and `beta` travel in [JSON batch](https://learn.microsoft.com/en-us/graph/json-batching) envelopes of up to 20 requests, one API version per envelope. So do the read-only actions `getByIds`, `getMemberGroups`, `getMemberObjects`, `checkMemberGroups` and `checkMemberObjects` (`POST` with a body, embedded in the envelope as is).
- **Writes are never batched:** every `POST` not listed here, and every `PUT`, `PATCH` and `DELETE`, is sent exactly once with `AzAPICall`, never in an envelope. This way, falling back to single calls after a failed envelope cannot run a write twice.
- **Azure Resource Manager (opt-in, `-enableARMBatch`):** `GET` requests, Azure Resource Graph queries and the read-only actions `policyStates/latest/summarize` (any scope), `Microsoft.Management/getEntities`, `serviceGroups/{id}/listAncestors` and `Microsoft.Carbon/carbonEmissionReports` (`POST`) to the global ARM host travel in ARM `/batch` envelopes. ARM `/batch` is used by the Azure portal but is **not a documented API**:
  - Only the configured global host is used; regional hosts would make ARM reject the whole envelope.
  - Asynchronous results (`202`, more than 20 requests per envelope) are polled.
  - Two failed envelopes in a row switch ARM batching off for the session (`$azAPICallConf['batchState']`), also for the ARM requests of the running call that were not sent yet.
- **Everything else** (other endpoints, `listenOn Headers` and `Raw`, Microsoft Graph raw content such as `.../photo/$value`, which `$batch` would return base64-encoded), and a request that is the only one of its envelope type in a round, is sent with `AzAPICall`. Exception: the next page of an Azure Resource Graph query stays in an envelope.
- **Requests:** `id` must be a unique string (the result is indexed by it). A body must be JSON only when the request can travel in an envelope.
- **Envelope requests have their own task name** (`AzAPICallBatch envelope: ...`), so error rules keyed on the caller's `-currentTask` (for example `Getting Resource Properties*`) do not apply to the envelope itself.
- **Per request, the same behaviour as `AzAPICall`:** output shape, paging (next pages of several lists travel together), error rules, `Retry-After`, shared waits per quota, retry budgets, token refresh, `skipOnErrorCode`, `listenOn StatusCode`, and `unhandledErrorAction`.
  - With `Stop` (default), the first unhandled error throws.
  - With `Continue` or `ContinueQuiet`, each result carries `Outcome` (`Success`, `Returned`, `Skipped`, `Failed`; also for requests sent with `AzAPICall`) and `Error` (empty when the request succeeded with a 2xx answer; filled when it ended `Returned`, `Skipped` or `Failed`, and for a non-2xx status also under `listenOn StatusCode`). An exception inside `AzAPICall` ends only its own request.
  - Requests to a host AzAPICall does not know are rejected during validation, before anything is sent.
- **Resilience:** a failed envelope's requests are sent one by one (with `-noFallback` they end as unhandled errors instead). Requests missing from a response twice are sent one by one.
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

- **Endpoint `MonitorMetrics`:** `POST https://<region>.metrics.monitor.azure.com/subscriptions/<id>/metrics:getBatch` reads metrics for up to 50 resources per call (one subscription, region and resource type). The token audience is `https://metrics.monitor.azure.com`. See README, "Supported endpoints".
- Use `-listenOn Content`: the answer's top-level array is `values`, which the default `Value` mode does not return. There is no paging.
- HTTP 529 (the API is overloaded) is retried as throttling, with exponential waits (2, 4, 8, 16, 32, then 60 seconds) unless the answer carries `Retry-After`.
- **AzureCloud only:** the hosts and token audiences of other clouds are not documented. Elsewhere `$azAPICallConf['azAPIEndpointUrls'].MonitorMetrics` is missing; callers can check it and fall back to the per-resource ARM metrics call.

## Fixes

- **503 and 504 with an unknown error code are retried for reads:** a 503 or 504 whose JSON error body no rule handled was an unhandled error. It is now retried like a 500 (after all other rules had their turn), but only for reads: `GET`, `HEAD`, the `POST`s that only read (Azure Resource Graph queries, the Microsoft Graph and ARM read-only actions, `metrics:getBatch`), and the envelopes of `AzAPICallBatch`. A write could run twice if sent again (for example a Logs Ingestion `POST`), so it is not retried. Errors without a body, or with a body that is not JSON, are retried as before (any method).
- **429 and 529 with a body that is not JSON are throttling:** such an answer (for example a gateway's HTML page) took the unexpected-error path: short waits, no `Retry-After`, no shared wait, and the call ended after 7 requests. It is now handled by the throttle rule like a 429 or 529 with a JSON body, in `AzAPICall` and for batch items.
- **The endpoint is taken from the host only:** for a URI without a path, the text after the host (query or fragment) could decide the endpoint and so which token was sent, for example `https://example.org?x=.metrics.monitor.azure.com` got a metrics token. Storage, Monitor ingestion and Kusto were matched the same way since before 2.0.0; all four now use only the host and port.
- **An invalid URI stops at once:** a URI that cannot be parsed (for example an empty host, `https://.metrics.monitor.azure.com/...`) failed inside `Invoke-WebRequest` without an HTTP response and was therefore retried up to 6 times, with waits of up to about a minute in total (since 2.0.0). `AzAPICall` now throws "Error - check uri" at once, as it does for a URI that does not start with `https://`, whatever `unhandledErrorAction` is. `AzAPICallBatch` rejects such a request during validation, before anything is sent.
- **Storage `NextMarker` pagination (backlog finding 5):** Storage XML listings stopped after the first page.
  - `AzAPICall` now sets the `marker` query parameter (URL-encoded once, replacing an existing one, other parameters kept).
  - It continues until `NextMarker` is empty, also across pages without entries.
  - A marker that repeats the current one ends the call per `unhandledErrorAction` instead of looping.
  - **Changed return shape:** for a listing with more than one page, `-listenOn Content` (and `Raw`) now returns one element per page, an array, where 2.0.0 returned the first page only. Code that follows `NextMarker` itself should remove that loop, or pass `-noPaging`. Code that casts the result to one `[xml]` document (for example a container list with more than 5,000 containers) must handle one document per page.
- **Throttle scope of Policy compliance summaries:** `POST .../policyStates/latest/summarize` is counted by ARM against the subscription's reads (measured live), not its writes. A throttled summary now makes the subscription's reads wait (`ARM:<subscription>:R`, or `ARM:tenant:R` at Management Group scope), as ARM does; before, it made the writes wait.
- **Token log lines no longer end up in results:** with `initAzAPICall -WriteMethod Output`, the log lines of `createBearerToken` ("+Processing new bearer token request ...") were written to the output stream and became part of the value `AzAPICall` returned when a token was requested during the call. They are now written as warnings, like `AzAPICall`'s other log lines.
- **Errors of `Getting Resource Properties*` tasks get the normal handling:** a rule for this task name (used by AzGovViz) returned `ResourceOrResourcegroupNotFound` for `ResourceGroupNotFound` and `ResourceNotFound`, but also kept every other error away from the rules after it. A 429 was not waited for, `AuthorizationFailed` and `InsufficientPermissions` were not retried, and an error without a body was not retried: the request ended as an unhandled error (with `Stop`, it threw). These errors are now handled as for any other task. 5xx errors and expired tokens were not affected (their rules come first).

## Internal changes

- **Internal helper functions travel with the configuration.**
  - Response shaping, next-page detection, `Retry-After` parsing, throttle scopes and the shared cool-down are separate internal functions now. They are used by `AzAPICall` and `AzAPICallBatch`.
  - `initAzAPICall` stores their texts in `$azAPICallConf['AzAPICallInternalFunctions']`. Runspaces that only define the function texts from `getAzAPICallFunctions` therefore keep working.
  - See CONTRIBUTING, "Internal helper functions".
- **The built-in error handler never sleeps:** all waits are returned to the caller, so `AzAPICallBatch` can apply them per request. The handler contract is documented in CONTRIBUTING, "Error handler contract".
- `initAzAPICall` creates three new configuration keys: `AzAPICallInternalFunctions`, `arrayAPICallTrackingBatchItems` and `batchState`.

## Compatibility

- **`getAzAPICallFunctions`** returns a fifth key, `funcAzAPICallBatch`.
- **Use a configuration created by `initAzAPICall` 2.1.0.** Inside the imported module, a configuration created by 2.0.0 still works. In a runspace that only has the function texts, `AzAPICall` 2.1.0 needs a 2.1.0 configuration; it stops with "AzAPICall internal functions are missing" otherwise.
- Behaviour of `AzAPICall` is unchanged from 2.0.0 except for the fixes above: Storage `NextMarker` paging (including its return shape), the throttle scope of `summarize`, token log lines with `-WriteMethod Output`, invalid URIs, the endpoint match on the host, 503 and 504 retried for reads, 429 and 529 as throttling (529 for every endpoint, also with a body that is not JSON), and the error handling of `Getting Resource Properties*` tasks (verified against recorded 2.0.0 results and 62 further scenarios).

## Backlog

All items listed in `CHANGE_SUMMARY_1.4.1-1.4.2.md` are resolved:

| Item | Resolved in |
| --- | --- |
| Bounded token-refresh retries (finding 3), Kusto cluster on refresh (finding 9) | 2.0.0 |
| Per-call authorization retry state (finding 8) | 2.0.0 |
| Explicit POST for the OIDC token exchange (finding 1) | 2.0.0 |
| Storage `NextMarker` pagination (finding 5) | 2.1.0 |

Known limitations:
- ARM `/batch` is unverified in sovereign clouds (the circuit breaker falls back to single calls).
- The shape of throttled Microsoft Graph batch items is taken from the documentation; it was not observed live.
- Microsoft Graph raw content is recognised by the `$value` segment only. Stream properties read without it (for example `applications/{id}/logo`) travel in `$batch` and come back base64-encoded; send such requests with `AzAPICall`.
- A Microsoft Graph batch item answered with a redirect (3xx; documented for some file and report downloads) is treated as an error and retried; send such requests with `AzAPICall`.
- Small differences from one `AzAPICall` per request: a batch item whose error body is not JSON is not retried as an unexpected error when it uses `listenOn StatusCode` or `skipOnErrorCode`; retry budgets start again when a request is finished by `AzAPICall` (it can be sent once more than the budget allows).
- The ARM `/batch` failure counter in `batchState` is not updated atomically across runspaces; the circuit breaker may switch off one envelope later.
- On PowerShell versions older than 7.4, characters outside ASCII in batched URLs (for example in a `$filter`) may be sent wrongly encoded; not tested.
