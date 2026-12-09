# Contributing to AzAPICall

Contributions to code, documentation, examples, and regression tests are welcome. Read the [documentation](https://julianhayward.github.io/AzAPICall/) for usage before starting.

## Development setup

- Use a currently supported PowerShell 7 release and Git. The [dev container](.devcontainer/devcontainer.json) (also the GitHub Codespace of this repository) has PowerShell 7.6, `Az.Accounts`, `PSScriptAnalyzer` and Git. It deliberately does not install AzAPICall from the PowerShell Gallery: import the development manifest instead.
- On a machine with AzAPICall installed from the PowerShell Gallery, `Import-Module AzAPICall` (by name) loads that version, not the code of this repository. Import by path, as shown below.
- Start from a clean checkout or review your existing changes before building: the build overwrites generated files and one development helper.
- Run the commands below from the **repository root**. The build uses paths relative to the working directory, not its own script directory.
- Live API testing requires `Az.Accounts`, an authenticated Azure context, appropriate permissions, and network access. Offline mocks and local packaging do not require an Azure login.
- The default build also requires `Find-Module` (provided by PowerShellGet) and access to the configured PowerShell repository containing the selected package. Use `-test` for local packaging without that lookup.

## Source layout: where to make changes

| Area | Purpose |
| --- | --- |
| [Development request function](pwsh/module/dev/AzAPICall/functions/AzAPICall.ps1) | Endpoint matching, requests, response processing, retries, and pagination. |
| [Development error rules](pwsh/module/dev/AzAPICall/functions/AzAPICallRuleSet.ps1) | Built-in API error handling. |
| [Token creation](pwsh/module/dev/AzAPICall/functions/createBearerToken.ps1) | Authentication and token renewal. |
| [Environment configuration](pwsh/module/dev/AzAPICall/functions/setAzureEnvironment.ps1) | Cloud-specific endpoint and audience configuration. |
| [Stable manifest](pwsh/module/dev/AzAPICall/AzAPICall.psd1) / [beta manifest](pwsh/module/dev/AzAPICall/AzAPICallBeta.psd1) | Package metadata, versions, and exported functions. |
| [Build script](pwsh/module/buildModule.ps1) | Packages the shared development functions into the selected distribution. |
| [Generated stable functions](pwsh/module/build/AzAPICall/functions/AzAPICallFunctions.ps1) / [generated beta functions](pwsh/module/build/AzAPICallBeta/functions/AzAPICallFunctions.ps1) | Combined distribution files; do not fix these directly. |

**Edit the individual development functions, not the combined build output.** Direct edits to generated functions are lost on the next build. Keep test scripts outside the development functions directory: every immediate `.ps1` file there is included in the package.

The [module loader](pwsh/module/dev/AzAPICall/AzAPICall.psm1) dot-sources the files in its `functions` directory. Development imports therefore load the individual files; built imports load the combined file. The manifest determines which functions are public. If adding a public function, review both package manifests.

### Internal helper functions

Some callers do not import the module inside `ForEach-Object -Parallel` runspaces. They copy only the function texts returned by `getAzAPICallFunctions` (`AzAPICall`, `AzAPICallBatch`, `createBearerToken`, `getJWTDetails`, `Logging`) and pass the configuration with `$using:`. Any other module function that `AzAPICall` or `AzAPICallBatch` calls would be "not recognized" there.

Therefore:

- `AzAPICall` and `AzAPICallBatch` call internal helpers (`azAPICall*` functions, such as `azAPICallAddResponseToCollection`, `azAPICallGetNextPage`, `azAPICallGetTargetEndpoint`, `azAPICallThrottle`) only if they are listed in [getAzAPICallInternalFunctions](pwsh/module/dev/AzAPICall/functions/getAzAPICallInternalFunctions.ps1).
- The `POST`s that only read (safe to send again) are listed in one place, [azAPICallGetReadOnlyPostKind](pwsh/module/dev/AzAPICall/functions/azAPICallGetReadOnlyPostKind.ps1). `AzAPICallBatch` uses it to decide which `POST`s travel in envelopes, `AzAPICall` uses it to decide whether a request that got no HTTP response is sent again, and the error handler uses it to retry a 503 or 504 for reads only. Add a read-only action there, not in `AzAPICallBatch`. A `POST` that is missing there is treated as a write.
- `initAzAPICall` stores their texts in `$AzAPICallConfiguration['AzAPICallInternalFunctions']`. At entry, `AzAPICall` and `AzAPICallBatch` define any missing helper from there, in their own scope.
- **When adding a helper, add it to that list**, keep it free of module-scope state, and add a test that runs it in a runspace with only the function texts from `getAzAPICallFunctions`.
- `Logging` cleans every message. Use [azAPICallCleanText](pwsh/module/dev/AzAPICall/functions/azAPICallCleanText.ps1) for text from answers, URIs and callers in an exception message. Both hold the same rules; change them together.
- A link from an answer is followed only if [azAPICallGetNextLinkIssue](pwsh/module/dev/AzAPICall/functions/azAPICallGetNextLinkIssue.ps1) finds nothing against it.
- `azAPICallUtcNowTicks` is the only place the throttle logic reads the clock; tests replace it.
- `AzAPICall` has a hidden parameter `-internalCallInfo` (a hashtable; named so that no prefix of it collides with another parameter, for example `-cal` for `-caller`) for `AzAPICallBatch`: `AzAPICall` fills it with how the call ended (`Outcome`, `StatusCode`, `Tries`, `Pages`, `ErrorBody`, `Reason`). **Every exit of `AzAPICall` (`return`, `break` out of the request loop) calls `setCallInfo` with its outcome first**; keep that when adding an exit.

### Error handler contract

The built-in error handler (`AzAPICallErrorHandler` in [AzAPICallRuleSet.ps1](pwsh/module/dev/AzAPICall/functions/AzAPICallRuleSet.ps1)) takes no parameters. It runs in a child scope of `AzAPICall` and reads these variables from it:

| Group | Variables |
| --- | --- |
| Configuration and call | `$AzAPICallConfiguration`, `$internalCallInfo` (set for the calls of `AzAPICallBatch`, for example `ReadOnlyEnvelope`; `$null` otherwise) |
| Request and response | `$uri`, `$method`, `$body`, `$currentTask`, `$targetEndpoint`, `$targetCluster`, `$listenOn`, `$validateAccess`, `$unhandledErrorAction` |
| Result of the attempt | `$actualStatusCode`, `$actualStatusCodePhrase`, `$catchResult` (parsed error body, or the plain text), `$rawException`, `$retryAfterSeconds` (wait requested by the server, or `$null`) |
| Retry state | `$tryCounter`, `$retryAuthorizationFailed` (limit), `$retryState` (per-call counters; the handler may update them), `$throttleSettings` |

The handler must not sleep or request tokens itself. It returns one of:

| Response | Effect in `AzAPICall` |
| --- | --- |
| `@{ action = 'retry'; retryAfterSeconds = <n> }` | Waits `<n>` seconds (capped at `maxWaitSeconds`, unless that is 0), then retries. Add `throttled = $true` for throttling: the wait is shared per quota scope and counted against the throttle budget. |
| `@{ action = 'refreshToken'; retryAfterSeconds = <n>; tokenRefreshLimit = <n> }` | Refreshes the token of the target endpoint (Kusto: the cluster) within the token-refresh budget, waits, retries. `tokenRefreshLimit` is optional. |
| `@{ action = 'break' }` | Ends the call and returns the results collected so far. |
| `@{ action = 'return'; returnVar = <value> }` | Ends the call and returns `<value>` (for example `'ResourceGroupNotFound'`). |
| `@{ action = 'returnCollection' }` | Ends the call and returns the results collected so far. |

Unhandled errors end in the handler itself: it logs and throws for `Stop`, or returns `break` for `Continue` and `ContinueQuiet`.

## How the build works

This is a **packaging script**, not a compiler, test runner, or publisher. Stable and beta use the same development function sources, with separate manifests, loaders, and output directories.

For the selected package, the script performs these steps:

1. **Read the version.** Load `ModuleVersion` from the stable or beta development manifest.
2. **Check the Gallery version unless `-test` is supplied.** Call `Find-Module` for `AzAPICall` or `AzAPICallBeta`. If the returned version equals the development version, stop with a version-conflict error. This is an equality check, not a guarantee that the development version is newer or publishable.
3. **Remove the selected package's previous outputs.** Delete its existing ZIP, combined functions file, copied manifest, and copied loader when present. This does not clean the entire output directory or the other package's output.
4. **Regenerate the version helper in the source tree.** Overwrite [getAzAPICallVersion.ps1](pwsh/module/dev/AzAPICall/functions/getAzAPICallVersion.ps1) with a function returning the selected manifest version.
5. **Concatenate functions.** Enumerate immediate `.ps1` files in the shared development functions directory, read each file as text, and write them, each ending with exactly one line break, to the selected combined functions file in one go. The order is the name order in which PowerShell lists the directory (it sorts the listing itself, on every system); the script does not resolve dependencies, so avoid introducing order-dependent top-level execution.
6. **Copy package metadata and loader.** Copy the selected development manifest and `.psm1` loader into the selected output directory.
7. **Create a ZIP.** Archive the selected output directory with `Compress-Archive`. The archive is named after the package and placed alongside its output directory.

The script uses `$ErrorActionPreference = 'Stop'`. A failure can leave partially regenerated output; it does not roll back earlier deletions or writes.

### Build modes

| Invocation | Package | Gallery lookup | Runs tests or publishes? |
| --- | --- | --- | --- |
| `./pwsh/module/buildModule.ps1 -test` | AzAPICall | No | No |
| `./pwsh/module/buildModule.ps1 -beta -test` | AzAPICallBeta | No | No |
| `./pwsh/module/buildModule.ps1` | AzAPICall | Yes | No |
| `./pwsh/module/buildModule.ps1 -beta` | AzAPICallBeta | Yes | No |

**`-test` only skips the Gallery lookup and version-conflict check.** It still deletes and recreates build outputs, rewrites the version helper, and creates the ZIP. It does not run regression tests or perform a dry run.

`AzAPICallBeta` is a separate package name, not simply an `-AllowPrerelease` variant of `AzAPICall`.

### Local stable build

From the repository root:

```powershell
./pwsh/module/buildModule.ps1 -test
```

Use a fresh PowerShell session to inspect the built module rather than an already loaded Gallery copy:

```powershell
Import-Module ./pwsh/module/build/AzAPICall/AzAPICall.psd1 -Force
Get-Command -Module AzAPICall
```

Importing the package is not an end-to-end API test. Authentication and calls to Azure are separate validation steps.

### Beta builds and version changes

For a beta package:

```powershell
./pwsh/module/buildModule.ps1 -beta -test
```

- Coordinate version bumps with the maintainer; a local test build does not require a version bump.
- Edit the selected development manifest, not the generated manifest or version helper.
- **Both builds overwrite the same development version helper.** After a beta build, it returns the beta manifest's version until regenerated by another build. Inspect that source change before submitting.
- Building stable does not update beta, and building beta does not update stable. Rebuild only the distribution(s) intended for the contribution.
- The script assumes the selected output directory and its `functions` directory already exist, as they do in the checkout. It does not create missing directories.
- Keep output directories free of unrelated files: the ZIP includes the whole selected package directory, not only the files regenerated in this run.
- Building does **not** publish to PowerShell Gallery, tag a release, stage files, or create a commit.

## Test and validate changes

### Test development code first

Import the development manifest in a fresh PowerShell session to test without rebuilding:

```powershell
Import-Module ./pwsh/module/dev/AzAPICall/AzAPICall.psd1 -Force
```

The [example script](pwsh/AzAPICallExample.ps1) also supports `-DevMode`. It is a live usage example, not an offline test suite; inspect its parameters and API calls before running it. The [forced error-handling script](pwsh/testForceErrorHandling.ps1) should likewise be reviewed before execution.

For regression tests, use isolated module scope and mock web requests, token creation, logging, and sleeps. Supply a fake `AzAPICallConfiguration` and dummy tokens. Never let an offline test fall through to real authentication or network calls. Cap mocked request counts so retry bugs cannot hang the test.

Test the behavior affected by the change, including where relevant:

- Success and failure responses, with `Stop`, `Continue`, and `ContinueQuiet`.
- Multi-page results, repeated continuation tokens, and `-noPaging`.
- Retry exhaustion and isolation between invocations.
- Output shapes for the affected `listenOn` modes.
- Stable and beta packaging, if both are part of the proposed change.

Existing regression scripts may target a proposed fix rather than current release behavior. Inspect each script's expectations and source-path parameters before treating it as a release gate. The build script does not discover or execute them.

### Validate the generated package

After an intended rebuild:

1. Check that the combined functions contain the source changes and the generated version matches the selected manifest.
2. Import the built manifest in a fresh session and inspect exports.
3. Run relevant regression checks against the built functions as well as development sources.
4. Review the Git diff for unintended source, metadata, or generated changes. Use `git diff --check` to detect whitespace problems.
5. Record what was tested, the PowerShell version, and whether tests were offline or live. Do not describe a successful build as a passing test suite.

### Checks on pull requests

These workflows run on every push and pull request to `main`. The first two can also be run locally from the repository root:

| Workflow | What it checks | Local command |
| --- | --- | --- |
| Build consistency | The committed packages in `pwsh/module/build` and their ZIPs are what `buildModule.ps1 -test` (and `-test -beta`) makes from `pwsh/module/dev`. On pull requests: a package whose built code changes needs a higher version (`ModuleVersion`, or the same version with a later `Prerelease` label or none). Runs on Windows. | `./pwsh/module/testBuildConsistency.ps1` (clean working tree), `./pwsh/module/testBuildConsistency.ps1 -BaseRef origin/main` |
| PSScriptAnalyzer | `pwsh/` with the [settings](.github/linters/.powershell-psscriptanalyzer.psd1), without the build output. The accepted findings are listed per rule and file in the script; any other finding fails. Lower a count when a change removes findings. | `./pwsh/module/testScriptAnalyzer.ps1` |
| zizmor | Security of the workflows themselves (permissions, pinned actions, script injection). | |
| DevSkim | Insecure code patterns; findings go to the Security tab and do not fail the run. | |
| Scorecard | Supply-chain practices of the repository (push to `main` only); the result is published. | |
| Dev container | Builds the [dev container](.devcontainer/devcontainer.json) and checks it inside: PowerShell version, modules, Git, no AzAPICall from the PowerShell Gallery, the development manifest imports, the extensions match [.vscode/extensions.json](.vscode/extensions.json). Runs when these files change and monthly. | `pwsh -NoProfile -File pwsh/module/testDevContainer.ps1` (inside the container) |

Actions are pinned to a commit SHA with the version as a comment; Dependabot proposes updates of the actions and of the dev container features weekly, for releases at least 14 days old. Jobs run only in `JulianHayward/AzAPICall`, not in copies of the repository.

## Documentation

The [documentation site](https://julianhayward.github.io/AzAPICall/) is the folder [docs](docs). GitHub Pages publishes it from `main`, so a merge to `main` puts it online.

- The pages are the Markdown files in `docs`. Link between them with the `.md` name; GitHub Pages turns these links into `.html`. Don't write two opening braces, or an opening brace and a percent sign, in a page: they have a special meaning in Jekyll.
- A new page also needs an entry in the menu ([default.html](docs/_layouts/default.html)).
- The diagram is [docs/_diagram/how-it-works.md](docs/_diagram/how-it-works.md) (Mermaid). `docs/how-it-works.html` is made from it; don't edit it directly. After a change, run:

```powershell
./docs/_diagram/Build-Diagram.ps1 -Open
```

## Submitting a contribution

- Keep changes focused and describe the problem, expected behavior, and compatibility impact.
- Include a reproducible example or regression check where practical. Remove credentials and sensitive tenant/resource information from examples and logs.
- Update the [documentation](#documentation) when parameters, endpoint support, output shapes, or failure behavior change.
- Generated distribution files are maintained in this repository. For contributions that include a rebuild, include the corresponding source and intended generated-file changes together; coordinate ZIP/release-artifact inclusion with the maintainer.
- Documentation-only contributions need not rebuild. A source-only contribution fails the build consistency check until the packages are rebuilt; say so in the pull request, and the maintainer rebuilds (and raises the version) before merging.
- Avoid unrelated stable/beta version changes or artifacts produced accidentally while testing.
- In the pull request, list the files or behavior changed, validation performed, known limitations, and whether the stable or beta package was rebuilt.
