# Scripts that write

Rules for scripts that create, change or delete something. They apply to everything that is not [a read](errors-and-retries.md#what-counts-as-a-read).

```powershell
$graph = $azAPICallConf['azAPIEndpointUrls'].MicrosoftGraph
$body = @{ displayName = 'New name' } | ConvertTo-Json
AzAPICall -uri "$graph/v1.0/groups/$groupId" -method PATCH -body $body -listenOn Content -AzAPICallConfiguration $azAPICallConf
```

## The call

- **Always pass `-method`.** Without it, the request is sent as `GET`.
- **Pass the body as JSON text:** convert it with `ConvertTo-Json`.
- **Use `-listenOn Content`.** The default returns nothing for a newly created object. With `StatusCode`, most errors are not handled: you get the number and must check it yourself.
- **Use `-noPaging`** for every `POST` that is not a query with pages.
- **Keep `-unhandledErrorAction Stop`.** With `Continue`, a write that worked and one that was refused can both return nothing. If your script must go on, use [AzAPICallBatch](azapicallbatch.md) and check `Outcome` and `StatusCode`.
- **Check for text:** some known errors [come back as text](errors-and-retries.md#some-errors-come-back-as-text), also with `Stop`.

## What can happen

- **A write can be sent more than once.** After a server error, AzAPICall tries again, even though the first try may have worked. If a `POST` must not run twice, write your own retry logic for it.
- **An error doesn't mean that nothing happened.** Read the object before you repeat the write.
- **202 means accepted, not finished.** AzAPICall doesn't wait for the end. Use `-listenOn Raw` and follow the `Location` or `Azure-AsyncOperation` header yourself.
- **207 can hide errors:** some parts worked, others didn't. Read the answer with `-listenOn Content`.
- **A redirect (3xx) ends as an error.** AzAPICall follows redirects for reads only.
- **The last writer wins.** Headers such as `If-Match` can't be sent.

## Your script

- **Build your own dry run.** `-WhatIf` does not stop AzAPICall. Put the call in `if ($PSCmdlet.ShouldProcess(...)) { }`.
- **Keep secrets out of `-uri` and `-currentTask`:** both are logged. The body of a write is logged only with `DebugAzAPICall`.
- **Don't switch the account** with `Set-AzContext` or `Connect-AzAccount` while your script runs. New tokens come from the account that is active at that moment.
- **Don't rely on an order in `AzAPICallBatch`.** If a read needs the result of a write, put it in a later call.
