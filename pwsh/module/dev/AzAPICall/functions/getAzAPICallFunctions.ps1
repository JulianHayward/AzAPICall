function getAzAPICallFunctions {
    $functions = @{
        funcAZAPICall         = $function:AzAPICall.ToString()
        funcCreateBearerToken = $function:createBearerToken.ToString()
        funcGetJWTDetails     = $function:getJWTDetails.ToString()
        funcLogging           = $function:Logging.ToString()
    }
    #AzAPICallBatch (2.1.0 and later); Test-Path also works when the function files are dot-sourced instead of imported
    if (Test-Path -LiteralPath 'function:AzAPICallBatch') {
        $functions.funcAzAPICallBatch = $function:AzAPICallBatch.ToString()
    }
    return $functions
}
