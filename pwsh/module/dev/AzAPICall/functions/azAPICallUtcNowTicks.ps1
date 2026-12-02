function azAPICallUtcNowTicks {
    #the only place AzAPICall reads the clock for throttle cool-downs (tests substitute a fake clock)
    return [DateTime]::UtcNow.Ticks
}
