param(
    [string]$JarPath = (Join-Path $PSScriptRoot '..\target\cybnexis-ipfix-collector-0.1.0-SNAPSHOT-netflow-v9.jar')
)

$resolvedJar = (Resolve-Path $JarPath -ErrorAction Stop).Path
if ($env:CYBNEXIS_NETFLOWV9_ENABLED -ne 'true') {
    throw 'Set CYBNEXIS_NETFLOWV9_ENABLED=true before starting this collector.'
}

$requiredTlsSettings = @(
    'CYBNEXIS_CENTRAL_BASE_URL',
    'CYBNEXIS_COLLECTOR_TLS_KEYSTORE',
    'CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD',
    'CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE',
    'CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD'
)
foreach ($name in $requiredTlsSettings) {
    if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name))) {
        throw "Required collector mTLS configuration variable is missing: $name"
    }
}
if (-not $env:CYBNEXIS_CENTRAL_BASE_URL.StartsWith(
        'https://', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'CYBNEXIS_CENTRAL_BASE_URL must use HTTPS.'
}

$java = Get-Command java -ErrorAction Stop
& $java.Source -jar $resolvedJar
exit $LASTEXITCODE
