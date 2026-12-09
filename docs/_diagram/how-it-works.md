# How AzAPICall works

Version 2.1.0. The diagrams leave out details such as debug output and special rules for single Azure services.

## Overview

You set up AzAPICall once, then call it as often as you like. It takes care of tokens, waits, retries and pages.

```mermaid
flowchart TD
    script(["<b>Your script</b>"]):::entry

    subgraph SETUP["Set up once"]
        direction LR
        connect["<b><nobr>Connect-AzAccount</nobr></b><br/>sign in to Azure"]
        init["<b>initAzAPICall</b><br/>checks the Az context and<br/>finds the endpoints of your cloud"]
        conf[("<b>$azAPICallConf</b><br/>tokens · endpoints · settings<br/>shared waits · error rules · tracking")]:::data
        connect --> init --> conf
    end

    subgraph CALL["Call as often as you like"]
        direction LR
        batch["<b>AzAPICallBatch</b><br/>many requests in one call"]
        single["<b>AzAPICall</b><br/>one request"]
        batch -- "uses" --> single
    end

    subgraph CARE["What AzAPICall takes care of"]
        direction TB
        tokens["<b>Tokens</b><br/>gets and renews them"]
        waits["<b>Throttling</b><br/>waits as long as needed"]:::wait
        retries["<b>Retries</b><br/>repeats what can be repeated"]:::wait
        pages["<b>Pages</b><br/>collects all pages of a list"]
    end

    subgraph APIS["Azure APIs"]
        direction TB
        arm["Azure Resource Manager<br/>Resource Graph"]:::azure
        msgraph["Microsoft Graph"]:::azure
        stor["Storage"]:::azure
        logs["Log Analytics<br/>Azure Data Explorer"]:::azure
        mon["Azure Monitor<br/>ingestion and metrics"]:::azure
    end

    script --> SETUP
    SETUP -- "goes into every call as<br/><nobr>-AzAPICallConfiguration</nobr>" --> CALL
    CALL --> CARE
    CARE <-- "requests<br/>and answers" --> APIS
    CARE --> result(["<b>Your result</b><br/>ready-to-use objects"]):::good

    classDef default fill:#deecf9,stroke:#0078d4,color:#323130
    classDef entry fill:#0078d4,stroke:#005a9e,color:#ffffff
    classDef ask fill:#ffffff,stroke:#605e5c,color:#323130
    classDef wait fill:#fff4ce,stroke:#c19c00,color:#323130
    classDef azure fill:#e0f2f2,stroke:#038387,color:#323130
    classDef data fill:#efe3ff,stroke:#8a3ffc,color:#323130
    classDef good fill:#dff6dd,stroke:#107c10,color:#323130
    classDef bad fill:#fde7e9,stroke:#a4262c,color:#323130
```

## AzAPICall

The path of one request. Every retry and every next page goes through the loop again.

```mermaid
flowchart TD
    start(["<b>AzAPICall</b><br/><nobr>-uri · -method</nobr> · <nobr>-body · -listenOn</nobr>"]):::entry

    subgraph PREPARE["1 · Prepare"]
        uri{{"Valid https address<br/>of a known Azure API?"}}:::ask
        token["<b>Take the token for this API</b><br/>or get one with createBearerToken"]
        cool["<b>Wait if this quota is throttled</b><br/>until it is free again"]:::wait
    end

    subgraph SEND["2 · Send"]
        request[["<b><nobr>Invoke-WebRequest</nobr></b><br/>calls the Azure API"]]:::azure
        track[("Add a record to<br/><b>arrayAPICallTracking</b>")]:::data
    end

    answer{{"<b>What came back?</b>"}}:::ask

    subgraph TROUBLE["4 · Error"]
        errStatus{{"<nobr>-listenOn</nobr><br/>StatusCode?"}}:::ask
        skip{{"Status listed in<br/><nobr>-skipOnErrorCode?</nobr>"}}:::ask
        rules[["<b>Error rules</b><br/>see the view “Errors and retries”"]]
        safe{{"Safe to send again?<br/>a read, or it never left"}}:::ask
        action{{"<b><nobr>-unhandledErrorAction</nobr></b>"}}:::ask
        number(["<b>Return the status number</b>"]):::good
        known(["<b>Return a short text</b><br/>such as Request_ResourceNotFound"]):::good
    end

    subgraph SUCCESS["3 · Success"]
        json{{"Is it JSON,<br/>or from Storage?"}}:::ask
        collect["<b>Collect what <nobr>-listenOn</nobr> asks for</b><br/>Value · Content · ContentProperties<br/>Headers · Raw · StatusCode"]
        more{{"Is there a next page?<br/>not asked with <nobr>-noPaging</nobr>"}}:::ask
        text(["<b>Return the text</b> as it is"]):::good
        done(["<b>Return the result</b>"]):::good
    end

    again(["<b>Once more</b><br/>next page, or after a wait or a new token"]):::wait

    start --> attempt(["<b>One attempt</b>"]):::wait
    attempt --> uri
    uri -- "no" --> badUri(["<b>Throw an error</b><br/>nothing is sent"]):::bad
    uri -- "yes" --> token --> cool --> request --> track --> answer

    answer -- "no answer" --> safe
    answer -- "error whose body<br/>is not JSON:<br/>up to 6 times" --> again
    answer -- "error status" --> errStatus
    answer -- "success (2xx)" --> json

    json -- "no" --> text
    json -- "yes" --> collect --> more
    more -- "no" --> done
    more -- "yes" --> again

    errStatus -- "yes" --> number
    errStatus -- "no" --> skip
    skip -- "no" --> rules
    rules -- "known error" --> known
    rules -- "temporary, or<br/>token expired" --> again
    rules -- "no rule helps,<br/>or limit reached" --> action
    safe -- "yes, up to<br/>5 or 6 times" --> again
    safe -- "no" --> action
    again ==> attempt

    skip -- "yes" --> partial(["<b>Return what was<br/>collected so far</b>"]):::good
    action -- "Continue<br/>ContinueQuiet" --> partial
    action -- "Stop" --> stop(["<b>Throw an error</b>"]):::bad

    classDef default fill:#deecf9,stroke:#0078d4,color:#323130
    classDef entry fill:#0078d4,stroke:#005a9e,color:#ffffff
    classDef ask fill:#ffffff,stroke:#605e5c,color:#323130
    classDef wait fill:#fff4ce,stroke:#c19c00,color:#323130
    classDef azure fill:#e0f2f2,stroke:#038387,color:#323130
    classDef data fill:#efe3ff,stroke:#8a3ffc,color:#323130
    classDef good fill:#dff6dd,stroke:#107c10,color:#323130
    classDef bad fill:#fde7e9,stroke:#a4262c,color:#323130
```

## Errors and retries

The error rules are checked from top to bottom; the first one that fits decides. The limits are the defaults.

```mermaid
flowchart TD
    err(["<b>The API answers with an error</b>"]):::entry

    r1{{"Temporary server error?<br/>500, 502, ServiceUnavailable, …"}}:::ask
    r2{{"Token expired<br/>or invalid?"}}:::ask
    r3{{"Access test denied?<br/><nobr>-validateAccess</nobr>"}}:::ask
    r4{{"Permission missing?<br/>AuthorizationFailed"}}:::ask
    r5{{"Known error of<br/>a certain API?"}}:::ask
    r6{{"Throttled?<br/>429, 529, TooManyRequests, …"}}:::ask
    r7{{"Other 503 or 504,<br/>and the request is a read?"}}:::ask
    r8{{"No error code<br/>and no message?"}}:::ask

    a1["<b>Try again</b> up to 15 times<br/>waits 1, 2, 3, … seconds, or <nobr>Retry-After</nobr>"]:::wait
    a2["<b>Get a new token and try again</b><br/>twice in a row at most"]:::wait
    a3(["<b>Return 'failed'</b>"]):::good
    a4["<b>Try again</b> up to 5 times<br/>new roles can take a moment"]:::wait
    a5(["<b>Return a short text</b><br/>Request_ResourceNotFound,<br/>SubscriptionCostDisabled, …"]):::good
    a6["<b>Wait, then try again</b><br/><nobr>Retry-After</nobr> of the API, or an estimate;<br/>300 seconds at a time, 30 minutes in total"]:::wait
    a6b[("<b>The wait is shared</b><br/>all requests on this quota wait,<br/>also in parallel runspaces")]:::data
    a7["<b>Try again</b> up to 15 times"]:::wait
    a8["<b>Try again</b> up to 5 times"]:::wait

    err --> r1
    r1 -- "yes" --> a1
    r1 -- "no" --> r2
    r2 -- "yes" --> a2
    r2 -- "no" --> r3
    r3 -- "yes" --> a3
    r3 -- "no" --> r4
    r4 -- "yes" --> a4
    r4 -- "no" --> r5
    r5 -- "yes" --> a5
    r5 -- "no" --> r6
    r6 -- "yes" --> a6 --- a6b
    r6 -- "no" --> r7
    r7 -- "yes" --> a7
    r7 -- "no" --> r8
    r8 -- "yes" --> a8

    unhandled{{"<b>No rule fits, or a limit is reached</b><br/><nobr>-unhandledErrorAction</nobr>"}}:::ask
    r8 -- "no" --> unhandled
    unhandled -- "Stop" --> throwError(["<b>Throw an error</b>"]):::bad
    unhandled -- "Continue<br/>ContinueQuiet" --> partial(["<b>Return what was<br/>collected so far</b>"]):::good

    classDef default fill:#deecf9,stroke:#0078d4,color:#323130
    classDef entry fill:#0078d4,stroke:#005a9e,color:#ffffff
    classDef ask fill:#ffffff,stroke:#605e5c,color:#323130
    classDef wait fill:#fff4ce,stroke:#c19c00,color:#323130
    classDef azure fill:#e0f2f2,stroke:#038387,color:#323130
    classDef data fill:#efe3ff,stroke:#8a3ffc,color:#323130
    classDef good fill:#dff6dd,stroke:#107c10,color:#323130
    classDef bad fill:#fde7e9,stroke:#a4262c,color:#323130
```

## AzAPICallBatch

Many requests in one call. Reads travel together where the API allows it; writes are always sent one by one.

```mermaid
flowchart TD
    start(["<b>AzAPICallBatch</b><br/><nobr>-requests</nobr>"]):::entry
    valid{{"All requests<br/>valid?"}}:::ask
    start --> valid
    valid -- "yes" ---> pending
    valid -- "no" --> invalid(["<b>Throw an error</b><br/>nothing is sent"]):::bad

    pending{{"<b>Next round:</b><br/>requests left?"}}:::ask
    ready["<b>Take the requests that are ready</b><br/>none ready: wait for the next one"]:::wait
    route{{"<b>How does<br/>each one travel?</b>"}}:::ask
    pending -- "yes" --> ready --> route
    pending -- "no" --> result(["<b>The results, by id</b><br/>Result · Outcome · StatusCode · Error<br/>Pages · Tries · Via"]):::good

    subgraph ROUTES["The three routes"]
        graphBatch[["<b>Microsoft Graph $batch</b><br/>Graph reads, up to 20 together"]]:::azure
        armBatch[["<b>ARM /batch</b><br/>ARM reads, up to 20 together<br/>only with <nobr>-enableARMBatch</nobr>"]]:::azure
        single[["<b>AzAPICall</b><br/>writes and everything else,<br/>one by one"]]:::azure
    end
    route -- "Graph read" --> graphBatch
    route -- "ARM read" --> armBatch
    route -- "other, or<br/>alone in its group" --> single

    envelope{{"Did the batch<br/>work?"}}:::ask
    graphBatch --> envelope
    armBatch --> envelope

    item{{"<b>Each answer in the batch</b><br/>pages and error rules<br/>as in AzAPICall"}}:::ask
    envelope -- "yes" --> item

    fallback["<b>Send its requests one by one</b><br/>or let them fail with <nobr>-noFallback</nobr>"]:::wait
    retry["<b>Put it in a later round</b>"]:::wait
    outcome["<b>Note the outcome</b><br/>Success · Returned · Skipped · Failed"]
    stop(["<b>Throw an error</b><br/>no results are returned"]):::bad

    envelope -- "no" --> fallback
    item -- "next page,<br/>or try again" --> retry
    item -- "done" --> outcome
    item -- "unhandled,<br/>with Stop" --> stop
    single --> outcome
    single -- "unhandled,<br/>with Stop" --> stop

    again(["<b>End of the round</b>"]):::wait
    fallback --> again
    retry --> again
    outcome --> again
    again ==> pending

    classDef default fill:#deecf9,stroke:#0078d4,color:#323130
    classDef entry fill:#0078d4,stroke:#005a9e,color:#ffffff
    classDef ask fill:#ffffff,stroke:#605e5c,color:#323130
    classDef wait fill:#fff4ce,stroke:#c19c00,color:#323130
    classDef azure fill:#e0f2f2,stroke:#038387,color:#323130
    classDef data fill:#efe3ff,stroke:#8a3ffc,color:#323130
    classDef good fill:#dff6dd,stroke:#107c10,color:#323130
    classDef bad fill:#fde7e9,stroke:#a4262c,color:#323130
```
