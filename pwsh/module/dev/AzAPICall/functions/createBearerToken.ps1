function createBearerToken {

    param (
        [Parameter(Mandatory)]
        [string]
        $targetEndPoint,

        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration,

        [Parameter()]
        [string]
        $TargetCluster
    )

    if ($targetEndPoint -eq 'Storage') {
        Logging -preventWriteOutput $true -logMessage " +Processing new bearer token request '$targetEndPoint' `"$($AzApiCallConfiguration['azAPIEndpointUrls'].$targetEndPoint)`" ($(($AzApiCallConfiguration['azAPIEndpointUrls']).StorageAuth))"
    }
    elseif ($targetEndPoint -in @('MonitorIngest', 'MonitorMetrics')) {
        Logging -preventWriteOutput $true -logMessage " +Processing new bearer token request '$targetEndPoint' `"$($AzApiCallConfiguration['azAPIEndpointUrls'].$targetEndPoint)`" ($(($AzApiCallConfiguration['azAPIEndpointUrls']).("$($targetEndPoint)Auth")))"
    }
    elseif ($targetEndPoint -eq 'Kusto') {
        if (-not $TargetCluster) {
            Logging -preventWriteOutput $true -logMessage " -targetEndPoint: '$targetEndPoint'; -targetCluster undefined: '$TargetCluster'"
            throw " -targetEndPoint: '$targetEndPoint'; -targetCluster undefined: '$TargetCluster'"
        }
        Logging -preventWriteOutput $true -logMessage " +Processing new bearer token request '$targetEndPoint' cluster '$TargetCluster'"
    }
    else {
        Logging -preventWriteOutput $true -logMessage " +Processing new bearer token request '$targetEndPoint' `"$($AzApiCallConfiguration['azAPIEndpointUrls'].$targetEndPoint)`""
    }

    if (($AzApiCallConfiguration['azAPIEndpointUrls']).$targetEndPoint -or $targetEndPoint -eq 'Kusto') {
        function setBearerAccessToken {
            param (
                [Parameter(Mandatory)]
                [string]
                $createdBearerToken,

                [Parameter(Mandatory)]
                [string]
                $targetEndPoint,

                [Parameter(Mandatory)]
                [object]
                $AzAPICallConfiguration,

                [Parameter()]
                [string]
                $TargetCluster
            )

            if ($targetEndPoint -eq 'Kusto') {
                $AzApiCallConfiguration['htBearerAccessToken'].$TargetCluster = $createdBearerToken
            }
            else {
                $AzApiCallConfiguration['htBearerAccessToken'].$targetEndPoint = $createdBearerToken
            }

            $dateTimeTokenCreated = (Get-Date -Format 'MM/dd/yyyy HH:mm:ss')
            $bearerDetails = getJWTDetails -token $createdBearerToken
            $bearerAccessTokenExpiryDateTime = $bearerDetails.expiryDateTime
            $bearerAccessTokenTimeToExpiry = $bearerDetails.timeToExpiry

            if ($targetEndPoint -eq 'Storage') {
                Logging -preventWriteOutput $true -logMessage " +Bearer token '$targetEndPoint' ($(($AzApiCallConfiguration['azAPIEndpointUrls']).StorageAuth)): [tokenRequestProcessed: '$dateTimeTokenCreated']; [expiryDateTime: '$bearerAccessTokenExpiryDateTime']; [timeUntilExpiry: '$bearerAccessTokenTimeToExpiry']" -logMessageForegroundColor 'DarkGray'
            }
            elseif ($targetEndPoint -in @('MonitorIngest', 'MonitorMetrics')) {
                Logging -preventWriteOutput $true -logMessage " +Bearer token '$targetEndPoint' ($(($AzApiCallConfiguration['azAPIEndpointUrls']).("$($targetEndPoint)Auth"))): [tokenRequestProcessed: '$dateTimeTokenCreated']; [expiryDateTime: '$bearerAccessTokenExpiryDateTime']; [timeUntilExpiry: '$bearerAccessTokenTimeToExpiry']" -logMessageForegroundColor 'DarkGray'
            }
            elseif ($targetEndPoint -eq 'Kusto') {
                Logging -preventWriteOutput $true -logMessage " +Bearer token '$targetEndPoint' ($TargetCluster): [tokenRequestProcessed: '$dateTimeTokenCreated']; [expiryDateTime: '$bearerAccessTokenExpiryDateTime']; [timeUntilExpiry: '$bearerAccessTokenTimeToExpiry']" -logMessageForegroundColor 'DarkGray'
            }
            else {
                Logging -preventWriteOutput $true -logMessage " +Bearer token '$targetEndPoint': [tokenRequestProcessed: '$dateTimeTokenCreated']; [expiryDateTime: '$bearerAccessTokenExpiryDateTime']; [timeUntilExpiry: '$bearerAccessTokenTimeToExpiry']" -logMessageForegroundColor 'DarkGray'
            }
        }

        $azContext = [Microsoft.Azure.Commands.Common.Authentication.Abstractions.AzureRmProfileProvider]::Instance.Profile.DefaultContext
        try {
            if ($targetEndPoint -eq 'Storage') {
                $tokenRequestEndPoint = ($AzApiCallConfiguration['azAPIEndpointUrls']).StorageAuth
                $createdBearerToken = ([Microsoft.Azure.Commands.Common.Authentication.AzureSession]::Instance.AuthenticationFactory.Authenticate($azContext.Account, $azContext.Environment, $azContext.Tenant.id.ToString(), $null, [Microsoft.Azure.Commands.Common.Authentication.ShowDialog]::Never, $null, "$tokenRequestEndPoint")).AccessToken
                setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -AzAPICallConfiguration $AzAPICallConfiguration
            }
            elseif ($targetEndPoint -in @('MonitorIngest', 'MonitorMetrics')) {
                #the endpoint url is a host suffix; the token audience is the matching ...Auth url
                $tokenRequestEndPoint = ($AzApiCallConfiguration['azAPIEndpointUrls']).("$($targetEndPoint)Auth")
                $createdBearerToken = ([Microsoft.Azure.Commands.Common.Authentication.AzureSession]::Instance.AuthenticationFactory.Authenticate($azContext.Account, $azContext.Environment, $azContext.Tenant.id.ToString(), $null, [Microsoft.Azure.Commands.Common.Authentication.ShowDialog]::Never, $null, "$tokenRequestEndPoint")).AccessToken
                setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -AzAPICallConfiguration $AzAPICallConfiguration
            }
            elseif ($targetEndPoint -eq 'Kusto') {
                $tokenRequestEndPoint = $TargetCluster
                $createdBearerToken = ([Microsoft.Azure.Commands.Common.Authentication.AzureSession]::Instance.AuthenticationFactory.Authenticate($azContext.Account, $azContext.Environment, $azContext.Tenant.id.ToString(), $null, [Microsoft.Azure.Commands.Common.Authentication.ShowDialog]::Never, $null, "$tokenRequestEndPoint")).AccessToken
                setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -targetCluster $TargetCluster -AzAPICallConfiguration $AzAPICallConfiguration
            }
            else {
                try {
                    $tokenRequestEndPoint = ($AzApiCallConfiguration['azAPIEndpointUrls']).$targetEndPoint
                }
                catch {
                    Logging -preventWriteOutput $true -logMessage ' failed "tokenRequestEndPoint" dfc4ced5-695b-4b6f-8ec9-464c1d886322'
                    throw $_
                }

                try {
                    $createdBearerToken = ([Microsoft.Azure.Commands.Common.Authentication.AzureSession]::Instance.AuthenticationFactory.Authenticate($azContext.Account, $azContext.Environment, $azContext.Tenant.id.ToString(), $null, [Microsoft.Azure.Commands.Common.Authentication.ShowDialog]::Never, $null, "$tokenRequestEndPoint")).AccessToken
                }
                catch {
                    Logging -preventWriteOutput $true -logMessage ' failed "createdBearerToken" 724378c1-37ef-42e2-9a84-16581ee48cf6'
                    throw $_
                }

                try {
                    setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -AzAPICallConfiguration $AzAPICallConfiguration
                }
                catch {
                    Logging -preventWriteOutput $true -logMessage ' failed "setBearerAccessToken" 37bd83b0-0b72-4cd5-ba59-d7b77d2a5d94'
                    throw $_
                }
            }
        }
        catch {
            #sends a request of the OIDC fallback: up to 3 tries on a temporary failure (no answer, 408, 429, 5xx), then the error message.
            #A failed Invoke-RestMethod keeps its request in the error (also in $Error): the Authorization header is removed at once, as
            #AzAPICall does for its own requests. The request is already disposed then: its body can no longer be read, nor changed.
            #-Debug:$false: with -Debug (or DebugPreference 'Continue'), Invoke-RestMethod would print the tokens
            $invokeOidcRequest = {
                param([hashtable]$requestParameters, [string]$errorMessage)
                $maxTries = 3
                for ($try = 1; $try -le $maxTries; $try++) {
                    try {
                        return Invoke-RestMethod @requestParameters -ErrorAction Stop -Debug:$false
                    }
                    catch {
                        $errorRecord = $_
                        $response = if ($errorRecord.Exception -is [Microsoft.PowerShell.Commands.HttpResponseException]) { $errorRecord.Exception.Response }
                        $requestMessages = @($errorRecord.TargetObject)
                        if ($response) { $requestMessages += $response.RequestMessage }
                        foreach ($requestMessage in $requestMessages) {
                            if ($requestMessage -is [System.Net.Http.HttpRequestMessage]) {
                                $null = $requestMessage.Headers.Remove('Authorization')
                            }
                        }
                        $statusCode = if ($response) { [int]$response.StatusCode } else { 0 }
                        $isTemporary = $statusCode -eq 0 -or $statusCode -in @(408, 429) -or $statusCode -ge 500
                        if (-not $isTemporary -or $try -eq $maxTries) {
                            Logging -preventWriteOutput $true -logMessage " -ERROR: $errorMessage" -logMessageWriteMethod 'Error'
                            throw "Error - $errorMessage"
                        }
                        Logging -preventWriteOutput $true -logMessage " $errorMessage - try $try of $maxTries failed ($(if ($statusCode) { $statusCode } else { 'no response' })); trying again"
                        Start-Sleep -Seconds (2 * $try)
                    }
                }
            }

            function createBearerTokenFromLoginEndPoint {
                param (
                    [Parameter(Mandatory)]
                    [string]
                    $TokenRequestEndPoint,

                    [Parameter(Mandatory)]
                    $Token,

                    [Parameter(Mandatory)]
                    $CodeRunPlatform,

                    [Parameter(Mandatory)]
                    [object]
                    $AzAPICallConfiguration
                )

                $loginUri = "$(($AzApiCallConfiguration['azAPIEndpointUrls']).Login)/$(($AzApiCallConfiguration['checkContext']).Tenant.Id)/oauth2/v2.0/token"

                if ($CodeRunPlatform -eq 'GitHubActions') {
                    $body = "scope=$($TokenRequestEndPoint)/.default&client_id=$(($AzApiCallConfiguration['checkContext']).Account.Id)&grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=$(([System.Net.WebUtility]::UrlEncode($Token.Value)))"
                }
                elseif ($CodeRunPlatform -eq 'AzureDevOps') {
                    $body = "scope=$($TokenRequestEndPoint)/.default&client_id=$(($AzApiCallConfiguration['checkContext']).Account.Id)&grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=$($Token)"
                }
                else {
                    Logging -preventWriteOutput $true -logMessage " -ERROR: OIDC - Unknown codeRunPlatform '$CodeRunPlatform'" -logMessageWriteMethod 'Error'
                    throw "Error - OIDC - Unknown codeRunPlatform '$CodeRunPlatform'"
                }

                $bearerToken = & $invokeOidcRequest @{ Uri = $loginUri; Method = 'POST'; Body = $body; ContentType = 'application/x-www-form-urlencoded' } "OIDC - Failed to get Bearer Token from Login endpoint '$loginUri'"

                <# Output the token
                $payloadBearerToken = ($bearerToken.access_token -split '\.')[1]
                if (($payloadBearerToken.Length % 4) -ne 0) {
                    $payloadBearerToken = $payloadBearerToken.PadRight($payloadBearerToken.Length + 4 - ($payloadBearerToken.Length % 4), '=')
                }
                [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($payloadBearerToken)) | ConvertFrom-Json | ConvertTo-Json
                #>

                return $bearerToken.access_token
            }

            if (($AzApiCallConfiguration['htParameters']).codeRunPlatform -eq 'GitHubActions') {
                if (($AzApiCallConfiguration['htParameters']).accountType -eq 'ClientAssertion') {
                    if ($_ -like '*AADSTS700024*' -or $_ -like '*ClientAssertionCredential authentication failed*') {
                        Logging -preventWriteOutput $true -logMessage " Running on '$(($AzApiCallConfiguration['htParameters']).codeRunPlatform)' OIDC accountType: '$(($AzApiCallConfiguration['htParameters']).accountType)' - Getting Bearer Token from Login endpoint '$(($AzApiCallConfiguration['azAPIEndpointUrls']).Login)'"

                        $audience = ($AzApiCallConfiguration['azAPIEndpointUrls']).TokenExchangeAudience
                        $url = '{0}&audience={1}' -f $ENV:ACTIONS_ID_TOKEN_REQUEST_URL, $audience
                        $gitHubJWT = & $invokeOidcRequest @{ Uri = $url; Headers = @{ Authorization = ('bearer {0}' -f $ENV:ACTIONS_ID_TOKEN_REQUEST_TOKEN) } } 'OIDC GH - Could not get OIDC token from GitHub'

                        $createBearerTokenFromLoginEndPointSplat = @{
                            'TokenRequestEndPoint'   = $tokenRequestEndPoint
                            'AzAPICallConfiguration' = $AzAPICallConfiguration
                            'Token'                  = $gitHubJWT
                            'CodeRunPlatform'        = $(($AzApiCallConfiguration['htParameters']).codeRunPlatform)
                        }
                        $createdBearerToken = (createBearerTokenFromLoginEndPoint @createBearerTokenFromLoginEndPointSplat)
                        Start-Sleep -Seconds 2
                        setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -targetCluster $TargetCluster -AzAPICallConfiguration $AzAPICallConfiguration
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage " -ERROR: OIDC GH - Not 'ClientAssertionCredential authentication failed'. `$_: $($_)"
                        $dumpErrorProcessingNewBearerToken = $true
                    }
                }
                else {
                    $dumpErrorProcessingNewBearerToken = $true
                }
            }
            elseif (($AzApiCallConfiguration['htParameters']).codeRunPlatform -eq 'AzureDevOps') {
                if (($AzApiCallConfiguration['htParameters']).accountType -eq 'ClientAssertion') {
                    if ($_ -like '*AADSTS700024*' -or $_ -like '*ClientAssertionCredential authentication failed*') {
                        Logging -preventWriteOutput $true -logMessage " Running on '$(($AzApiCallConfiguration['htParameters']).codeRunPlatform)' OIDC accountType: '$(($AzApiCallConfiguration['htParameters']).accountType)' - Getting Bearer Token from Login endpoint '$(($AzApiCallConfiguration['azAPIEndpointUrls']).Login)'"

                        #region get token
                        if (-not $env:SYSTEM_ACCESSTOKEN -or [string]::IsNullOrWhiteSpace($env:SYSTEM_ACCESSTOKEN)) {
                            Logging -preventWriteOutput $true -logMessage "-ERROR: OIDC ADO - Could not find access token, check if the environment variable 'SYSTEM_ACCESSTOKEN' exists and has valid data. https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops&tabs=yaml#systemaccesstoken" -logMessageWriteMethod 'Error'
                            throw "Error - OIDC ADO - Could not find access token, check if the environment variable 'SYSTEM_ACCESSTOKEN' exists and has valid data. https://learn.microsoft.com/en-us/azure/devops/pipelines/build/variables?view=azure-devops&tabs=yaml#systemaccesstoken"
                        }

                        try {
                            $serviceConnectionId = (Get-ChildItem -ErrorAction Stop -Path Env: -Recurse -Include ENDPOINT_DATA_*)[0].Name.Split('_')[2]
                            $uri = "${env:SYSTEM_TEAMFOUNDATIONCOLLECTIONURI}${env:SYSTEM_TEAMPROJECTID}/_apis/distributedtask/hubs/build/plans/${env:SYSTEM_PLANID}/jobs/${env:SYSTEM_JOBID}/oidctoken?serviceConnectionId=${ServiceConnectionId}&api-version=7.1-preview.1"
                        }
                        catch {
                            Logging -preventWriteOutput $true -logMessage "-ERROR: OIDC ADO - Could not find service connection ID, check if the environment variable 'ENDPOINT_DATA_*' exists and has valid data" -logMessageWriteMethod 'Error'
                            throw "Error - OIDC ADO - Could not find service connection ID, check if the environment variable 'ENDPOINT_DATA_*' exists and has valid data"
                        }

                        $invokeSplat = @{
                            'Uri'         = $uri
                            'Method'      = 'POST'
                            'Headers'     = @{
                                'Authorization' = "Bearer $($env:SYSTEM_ACCESSTOKEN)"
                            }
                            'ContentType' = 'application/json'
                        }
                        $oidcToken = (& $invokeOidcRequest $invokeSplat 'OIDC ADO - Could not get OIDC token from Azure DevOps').oidcToken
                        #endregion get token

                        $createBearerTokenFromLoginEndPointSplat = @{
                            'TokenRequestEndPoint'   = $tokenRequestEndPoint
                            'AzAPICallConfiguration' = $AzAPICallConfiguration
                            'Token'                  = $oidcToken
                            'CodeRunPlatform'        = $(($AzApiCallConfiguration['htParameters']).codeRunPlatform)
                        }
                        $createdBearerToken = (CreateBearerTokenFromLoginEndPoint @createBearerTokenFromLoginEndPointSplat)
                        Start-Sleep -Seconds 2
                        setBearerAccessToken -createdBearerToken $createdBearerToken -targetEndPoint $targetEndPoint -targetCluster $TargetCluster -AzAPICallConfiguration $AzAPICallConfiguration
                    }
                    else {
                        Logging -preventWriteOutput $true -logMessage " -ERROR: OIDC ADO - Not 'ClientAssertionCredential authentication failed'. `$_: $($_)"
                        $dumpErrorProcessingNewBearerToken = $true
                    }
                }
                else {
                    $dumpErrorProcessingNewBearerToken = $true
                }
            }
            else {
                $dumpErrorProcessingNewBearerToken = $true
            }

            if ($dumpErrorProcessingNewBearerToken) {
                Logging -preventWriteOutput $true -logMessage "Likely your Azure credentials have not been set up or have expired, please run 'Connect-AzAccount -tenantId <tenantId>'" -logMessageForegroundColor 'DarkRed'
                #Logging -preventWriteOutput $true -logMessage "It could also well be that there are multiple context in cache, please run 'Clear-AzContext' and then run 'Connect-AzAccount -tenantId <tenantId>'." -logMessageForegroundColor 'DarkRed'
                Logging -preventWriteOutput $true -logMessage "-ERROR processing new bearer token request ($(($AzApiCallConfiguration['htParameters']).codeRunPlatform)) for targetEndPoint '$targetEndPoint' ($($AzApiCallConfiguration['azAPIEndpointUrls'].$targetEndPoint)): $_" -logMessageWriteMethod 'Error'
                throw 'Error - check the last console output for details'
            }
        }
    }
    else {
        Logging -preventWriteOutput $true -logMessage "targetEndPoint: '$targetEndPoint' unknown" -logMessageWriteMethod 'Error'
        throw "targetEndPoint: '$targetEndPoint' unknown"
    }
}
