function azAPICallThrottle {
    #shared throttle cool-down per quota scope ($AzAPICallConfiguration['throttleState']: scope -> UTC ticks)
    #-setSeconds >= 0 publishes 'not before now + setSeconds' (the later time wins)
    #always returns the milliseconds still to wait for the scope (0 = go); never sleeps
    param (
        [Parameter(Mandatory)]
        [object]
        $AzAPICallConfiguration,

        [Parameter(Mandatory)]
        [string]
        $scope,

        [Parameter()]
        [double]
        $setSeconds = -1
    )

    $throttleState = $AzAPICallConfiguration['throttleState']
    if (-not $throttleState) { return 0 }
    $nowTicks = azAPICallUtcNowTicks
    if ($setSeconds -ge 0) {
        $notBeforeTicks = $nowTicks + [long]($setSeconds * [TimeSpan]::TicksPerSecond)
        [System.Threading.Monitor]::Enter($throttleState.SyncRoot)
        try {
            if (-not ([long]$throttleState[$scope] -ge $notBeforeTicks)) {
                $throttleState[$scope] = $notBeforeTicks
            }
        }
        finally {
            [System.Threading.Monitor]::Exit($throttleState.SyncRoot)
        }
    }
    $currentNotBeforeTicks = $throttleState[$scope]
    if (-not $currentNotBeforeTicks) { return 0 }
    $waitMilliseconds = [Math]::Ceiling(([long]$currentNotBeforeTicks - $nowTicks) / [TimeSpan]::TicksPerMillisecond)
    if ($waitMilliseconds -lt 0) { return 0 }
    return $waitMilliseconds
}
