# Security Policy

This document outlines security procedures for the AzAPICall PowerShell module (AzAPICall and AzAPICallBeta).

We appreciate your dedication to responsible disclosure and will make every effort to acknowledge your contributions.

## Supported Versions

Latest - the latest version of AzAPICall (and AzAPICallBeta) on the PowerShell Gallery. Fixes are released as a new version; older versions are not patched.

## Reporting a Vulnerability

Please report a suspected vulnerability privately on GitHub: [Report a vulnerability](https://github.com/JulianHayward/AzAPICall/security/advisories/new) (tab **Security** of the repository > **Report a vulnerability**). Please don't open a public issue.

AzAPICall requests and holds bearer tokens and sends them to Azure APIs, so these are examples of what to report this way:

- a token sent to a host it was not issued for, or a token for the wrong audience
- a token, client secret or other credential written to the output, the console or the API call tracking
- a request sent to a host other than the one the caller passed

Here are some helpful details to include in your report:

- a detailed description of the issue
- the steps required to reproduce the issue
- versions of the module that may be affected by the issue
- if known, any mitigations for the issue

Never include real tokens, secrets or tenant details; describe them or replace them with placeholders.

If the issue is confirmed, we will release a patch as soon as possible likely within 1 day to 30 days depending on complexity.

## How fixes are published

- A confirmed vulnerability gets a GitHub Security Advisory in this repository (tab **Security** > **Advisories**), published together with the fixed version - with a CVE when warranted and credit to the reporter (unless you prefer not to be named).
- The fixed version is published on the [PowerShell Gallery](https://www.powershellgallery.com/packages/AzAPICall). Its entry in the release notes (`CHANGE_SUMMARY_<from>-<to>.md` in this repository) starts with **Security** and links the advisory once it is published.
- The PowerShell Gallery has no vulnerability alerts, and Dependabot does not cover PowerShell modules. Keep AzAPICall current with `Update-Module AzAPICall` (add `-AllowPrerelease` while a fix is only in a prerelease such as `2.1.0-preview3`); tools that pin a version (`Install-Module -RequiredVersion`) need to move their pin to the fixed version.

## Tokens in your script

- `$azAPICallConf` holds every token AzAPICall has requested (`htBearerAccessToken`). Don't write the configuration out as a whole (`ConvertTo-Json`, `Export-Clixml`, a log or a transcript); export `$azAPICallConf['arrayAPICallTracking']` instead.
- A call that fails before it starts, for example with a wrong parameter value, keeps its parameters in the error in `$Error`, the configuration included. Don't export `$Error` with a large `-Depth`.
