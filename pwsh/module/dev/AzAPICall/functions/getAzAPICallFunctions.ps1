function getAzAPICallFunctions {
    $functions = @{
        funcAZAPICall         = $function:AzAPICall.ToString()
        funcCreateBearerToken = $function:createBearerToken.ToString()
        funcGetJWTDetails     = $function:getJWTDetails.ToString()
        funcLogging           = $function:Logging.ToString()
    }
    #AzAPICallBatch is only included where the module exports it (AzAPICallBeta)
    if ($ExecutionContext.SessionState.Module.ExportedFunctions.ContainsKey('AzAPICallBatch')) {
        $functions.funcAzAPICallBatch = $function:AzAPICallBatch.ToString()
    }
    return $functions
}
