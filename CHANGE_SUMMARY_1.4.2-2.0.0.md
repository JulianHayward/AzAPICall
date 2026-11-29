# Change summary: AzAPICall 1.4.2 → 2.0.0

2.0.0 is a major version because the contract of the error handler (RuleSet) changed. See [Breaking changes](#breaking-changes).

## Throttling

- **Honours `Retry-After`:** throttled requests wait as long as the API asks instead of an estimated 20 seconds or more. The wait is read from `Retry-After` (seconds or HTTP date), the Cost Management `*-retry-after` headers (largest wins) and, for Azure Resource Graph, `x-ms-user-quota-resets-after`. Without such a header the 1.x estimate still applies. Measured with Azure Resource Graph, which asked for 1 to 5 seconds per throttled query: 40 queries in parallel took 42 s with 1.4.2 (20 × 20 s waits), against about 12 s when the server's wait is used.
- **Shared wait per quota:** a throttled request publishes its wait in `$azAPICallConf['throttleState']`. Other requests on the same quota, including `ForEach-Object -Parallel` runspaces sharing the configuration, wait instead of being throttled too. Scopes: ARM per subscription (or tenant) and read/write/delete; Resource Graph; Cost Management query; Microsoft Graph per first path segment; other endpoints per host.
- **5xx responses** with `Retry-After` wait at least that long.
- **Throttle budget per call:** `maxThrottleRetries` (consecutive, default unlimited as before) and `maxThrottleWaitSeconds` (cumulative, default 1800). Previously a permanently throttled request retried forever.
- **New settings** in `$azAPICallConf['throttleSettings']`, created by `initAzAPICall`: `honourRetryAfter`, `shareCooldown`, `maxWaitSeconds`, `jitterMilliseconds`, `maxThrottleRetries`, `maxThrottleWaitSeconds`, `maxTokenRefresh`. See README, "Throttling and retries".

## Fixes

- **Per-call `AuthorizationFailed` budget (backlog finding 8):** the retry count was module-scoped and not reset after a call recovered, so later calls received fewer than 5 retries. Each call now has its own count.
- **Bounded token refresh (backlog finding 3):** expired or invalid tokens are refreshed at most `maxTokenRefresh` (2) consecutive times per call; the budget resets after a successful response. Previously a token the API kept rejecting caused an endless refresh loop. The Storage "token is expired" path is bounded the same way. Kusto 401 keeps its limit of 7.
- **Kusto token refresh (backlog finding 9):** generic token errors on Kusto now refresh the token of the target cluster.
- **OIDC token exchange uses POST (backlog finding 1):** the GitHub Actions and Azure DevOps fallback sent the token request as GET.
- **No stale state between attempts:** status, error body and exception are reset per attempt. A 401 followed by a 503 with an empty body no longer triggers a second token refresh.
- **Response-less exceptions are retried:** an exception without an HTTP response matched `skipOnErrorCode` (`$null -in $null`) and silently returned an empty result. It is now retried by the default rule (up to 6 tries).
- Removes a leftover `Write-Host` that printed the error body of `OperationNotAllowed` throttling responses.

## Breaking changes

- **Custom RuleSets (`initAzAPICall -AzAPICallCustomRuleSet`) written for 1.x need changes.** The built-in error handler no longer sleeps or requests tokens itself; `AzAPICall` does:
  - Return `@{ action = 'retry'; retryAfterSeconds = <n> }` instead of calling `Start-Sleep`. Add `throttled = $true` for throttling responses so the wait is shared and counted against the throttle budget.
  - Return `@{ action = 'refreshToken'; retryAfterSeconds = <n> }` instead of calling `createBearerToken`. Optional `tokenRefreshLimit` overrides `maxTokenRefresh`.
  - Use `$retryState.AuthorizationFailed` instead of `$script:retryAuthorizationFailedCounter`.
  - The handler can read `$retryAfterSeconds` (wait requested by the server, or `$null`) and `$throttleSettings`.
- `API call tracking`: `RetryAuthorizationFailedCounter` now shows the count of the current call, not the module-wide count.

## Other changes

- Updates the version from **1.4.2 to 2.0.0** (AzAPICall). AzAPICallBeta is unchanged.

## Backlog

### Storage `NextMarker` pagination (review finding 5)

Unchanged from the 1.4.1 → 1.4.2 backlog: Storage XML listings stop after the first page. See `CHANGE_SUMMARY_1.4.1-1.4.2.md`.
