# Errors and retries

AzAPICall waits and tries again where that helps. This page explains what it does, what you get when it gives up, and what you can change. The [diagram](how-it-works.html#errors-and-retries) shows the order of the rules.

## Incomplete results

If an error can't be solved, `-unhandledErrorAction` decides:

| Value | What happens |
| --- | --- |
| `Stop` (default) | AzAPICall throws an error. |
| `Continue` | AzAPICall logs the details and returns what it has collected so far. |
| `ContinueQuiet` | The same with a shorter message. |

> **With `Continue` and `ContinueQuiet`, results can be incomplete.** If page 3 of 10 fails, you get pages 1 and 2.

To find out how a request ended, send it with [AzAPICallBatch](azapicallbatch.md) and `-unhandledErrorAction ContinueQuiet`, even if it is only one. Its `Outcome` tells you whether an empty result is really empty.

A few errors outside the rules throw in any case.

### Some errors come back as text

For some known errors, AzAPICall returns a text, whatever `-unhandledErrorAction` says. An example is `Request_ResourceNotFound` for a Microsoft Graph object that doesn't exist. Check for it before you use the result:

```powershell
$user = AzAPICall -uri "$graph/v1.0/users/$userId" -listenOn Content -AzAPICallConfiguration $azAPICallConf
if ($user -eq 'Request_ResourceNotFound') {
    # there is no such user
}
```

## Throttling

When an API answers "too many requests" (429 and similar), AzAPICall waits as long as the API asks, then tries again. If the API doesn't say how long, AzAPICall estimates.

Other requests on the same quota wait too, also in parallel runspaces that use the same `$azAPICallConf`. Requests on other quotas go on:

| API | Who waits |
| --- | --- |
| Azure Resource Manager | requests to the same subscription, separately for reads, writes and deletes |
| Azure Resource Graph | all queries |
| Cost Management | all queries |
| Microsoft Graph | requests to the same kind of object, for example `users` or `groups` |
| Other APIs | requests to the same host |

### Settings

Change them after `initAzAPICall`, for example:

```powershell
$azAPICallConf['throttleSettings'].maxThrottleWaitSeconds = 3600
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `maxWaitSeconds` | `300` | Longest single wait. `0`: no limit, except that a wait the API asks for counts up to 24 hours. |
| `maxThrottleWaitSeconds` | `1800` | Longest wait in total until a request succeeds. Every page of a list starts again. `0`: no limit. |
| `maxThrottleRetries` | `0` | Number of retries. `0`: no limit. |
| `honourRetryAfter` | `$true` | Wait as long as the API asks. `$false`: always estimate, as in version 1. |
| `shareCooldown` | `$true` | Other requests on the same quota wait too. |
| `jitterMilliseconds` | `500` | Random extra wait, so that parallel requests don't all start at the same moment. |
| `maxTokenRefresh` | `2` | How often in a row AzAPICall gets a new token after a sign-in error. |

## Which errors are tried again

| Error | Tried again |
| --- | --- |
| Throttled: 429, 529 and similar | up to 30 minutes of waiting |
| Server errors: 500, 502, or a code such as `ServiceUnavailable`, `GatewayTimeout`, `InternalServerError` | up to 15 times |
| 503 or 504 with an unknown code | up to 15 times, reads only |
| Token expired | twice in a row, with a new token |
| `AuthorizationFailed` | up to 5 times |
| `DenyAssignmentAuthorizationFailed` | no |
| Error without a code and a message | up to 5 times |
| Error that is not JSON, for example an HTML page | up to 6 times, also with `-skipOnErrorCode` |
| No answer: connection lost, or your [time limit](#set-a-time-limit) reached | up to 5 or 6 times, [reads](#what-counts-as-a-read) only |

A write can therefore be sent more than once; see [Scripts that write](scripts-that-write.md).

## No answer

If a connection breaks, nobody knows whether the API has carried out the request. So AzAPICall sends it again only if it is a read. A write ends as an error: check what happened before you repeat it. Only a write that can't have reached the API, for example because the name wasn't found, is sent again (PowerShell 7.4 and later).

### What counts as a read

- `GET` and `HEAD`
- Queries sent as `POST`: Azure Resource Graph, Cost Management, Log Analytics, Azure Data Explorer, `metrics:getBatch`
- The Microsoft Graph and Azure Resource Manager `POST`s [that only read](azapicallbatch.md#what-is-batched)

Everything else is a write. An Azure Resource Manager `POST` to the address of one region is always a write.

## Set a time limit

AzAPICall waits for an answer without a limit. To end requests that hang:

```powershell
$azAPICallConf['requestSettings'].timeoutSeconds = 300
```

Choose more than your slowest request needs; a Log Analytics query can take 10 minutes. The limit counts until the answer starts, not for the whole download. A read that ran into the limit is sent again up to 5 times, a write never. Getting a token is not limited.
