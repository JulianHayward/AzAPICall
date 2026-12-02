function azAPICallGetRetryAfterSeconds {
    #returns the wait the server asks for in whole seconds (at least 1), or $null when the response carries none
    #sources: Retry-After (seconds or HTTP-date), Cost Management '*-retry-after' headers (largest wins),
    #and the Azure Resource Graph quota reset (hh:mm:ss) when no retry-after header is present
    param (
        [Parameter()]
        [object]
        $Headers
    )

    if ($null -eq $Headers) { return $null }
    $headerValues = @{}
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($headerKey in $Headers.Keys) { $headerValues["$headerKey".ToLower()] = (@($Headers[$headerKey]) -join ',') }
    }
    else {
        foreach ($header in $Headers) { $headerValues["$($header.Key)".ToLower()] = (@($header.Value) -join ',') }
    }

    $candidates = [System.Collections.ArrayList]@()
    foreach ($headerKey in $headerValues.Keys) {
        if ($headerKey -eq 'retry-after' -or $headerKey -like 'x-ms-ratelimit-microsoft.costmanagement-*-retry-after') {
            $headerValue = "$($headerValues[$headerKey])".Trim()
            $number = 0.0
            $date = [DateTimeOffset]::MinValue
            if ([double]::TryParse($headerValue, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number)) {
                #Infinity and NaN parse as numbers too: only finite values count
                if ([double]::IsFinite($number) -and $number -ge 0) { $null = $candidates.Add($number) }
            }
            elseif ([DateTimeOffset]::TryParse($headerValue, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date)) {
                #the clock is read through azAPICallUtcNowTicks, like all throttle timing (tests replace it)
                $now = [DateTimeOffset]::new((azAPICallUtcNowTicks), [TimeSpan]::Zero)
                $null = $candidates.Add([Math]::Max(0.0, ($date - $now).TotalSeconds))
            }
        }
    }
    if ($candidates.Count -eq 0 -and $headerValues['x-ms-user-quota-resets-after']) {
        $timeSpan = [TimeSpan]::Zero
        if ([TimeSpan]::TryParse($headerValues['x-ms-user-quota-resets-after'], [System.Globalization.CultureInfo]::InvariantCulture, [ref]$timeSpan)) {
            $null = $candidates.Add($timeSpan.TotalSeconds)
        }
    }
    if ($candidates.Count -eq 0) { return $null }
    #capped at one day before the cast: a huge value (9999999999, a far-future date) must not overflow [int] and end the call;
    #AzAPICall caps a single wait at maxWaitSeconds anyway
    $maximum = [Math]::Min(86400.0, [double]($candidates | Measure-Object -Maximum).Maximum)
    return [int][Math]::Max(1.0, [Math]::Ceiling($maximum))
}
