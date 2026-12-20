param(
    [string]$JarPath = (Join-Path $PSScriptRoot '..\target\cybnexis-ipfix-collector-0.1.0-SNAPSHOT-netflow-v9.jar')
)

$ErrorActionPreference = 'Stop'
$resolvedJar = (Resolve-Path $JarPath -ErrorAction Stop).Path
$java = Get-Command java -ErrorAction Stop
$startInfo = [System.Diagnostics.ProcessStartInfo]::new()
$startInfo.FileName = $java.Source
$startInfo.Arguments = '-jar "' + $resolvedJar + '"'
$startInfo.UseShellExecute = $false
$startInfo.CreateNoWindow = $true
$startInfo.RedirectStandardOutput = $true
$startInfo.RedirectStandardError = $true
$startInfo.EnvironmentVariables['CYBNEXIS_NETFLOWV9_ENABLED'] = 'true'
$startInfo.EnvironmentVariables['CYBNEXIS_COLLECTOR_ID'] = 'package-security-check'
$startInfo.EnvironmentVariables['CYBNEXIS_DEPLOYMENT_ID'] = 'isolated-package-check'
$startInfo.EnvironmentVariables['CYBNEXIS_CENTRAL_BASE_URL'] = 'http://127.0.0.1:8443'
$startInfo.EnvironmentVariables['CYBNEXIS_NETFLOWV9_SPOOL_KEY_HEX'] = '42' * 32

$process = [System.Diagnostics.Process]::new()
$process.StartInfo = $startInfo
if (-not $process.Start()) {
    throw 'Packaged NetFlow v9 process could not be started.'
}
$stdout = $process.StandardOutput.ReadToEndAsync()
$stderr = $process.StandardError.ReadToEndAsync()
if (-not $process.WaitForExit(15000)) {
    Stop-Process -Id $process.Id -Force
    throw 'Packaged NetFlow v9 did not fail closed for an HTTP central URL.'
}
$output = $stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()
if ($process.ExitCode -eq 0 -or
        $output -notmatch 'Central URL must use HTTPS') {
    throw 'Packaged NetFlow v9 did not reject insecure central delivery.'
}
Write-Output 'PASS: packaged NetFlow v9 rejects loopback HTTP central delivery without fallback.'
