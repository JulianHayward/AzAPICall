---
name: Bug report
about: Create a report to help us improve
title: ''
labels: ''
assignees: ''

---

<!-- Suspected security vulnerability (for example a token sent to the wrong host or written to the output)? Please don't open
an issue - report it privately: SECURITY.md -->

**AzAPICall version**
`(Get-Module AzAPICall).Version` and, for a prerelease such as 2.1.0-preview1, `(Get-Module AzAPICall).PrivateData.PSData.Prerelease` (or the same for AzAPICallBeta) - please only report a bug if you are running the latest version

**PowerShell version**
`$PSVersionTable.PSVersion`

**Where it runs**
e.g. Console, Azure DevOps, GitHub Actions, Cloud Shell, GitHub Codespaces .. and the tool that calls AzAPICall, if any (e.g. Azure Governance Visualizer, AzADServicePrincipalInsights, your own script)

**The call**
`AzAPICall` or `AzAPICallBatch`; method, uri (the pattern is enough, e.g. `https://management.azure.com/subscriptions/<id>/resourcegroups?api-version=2021-04-01`), `-listenOn`, and parameters such as `-enableARMBatch` or `-unhandledErrorAction`

**Describe the bug**
A clear and concise description of what the bug is, and what you expected instead

**Output**
Paste the console output as text, including the lines starting with `!` and an ID (e.g. `!f97434b8 Please report at ... and provide the following dump`) and the dump after them.
Replace tenant IDs, subscription IDs, object IDs and user names with placeholders. Never paste tokens or secrets.

**Additional context**
Add any other context about the problem here (e.g. throttling, many parallel runspaces, a sovereign cloud).
