param(
    [switch]$UseEmptyPassword,
    [switch]$UseProtectedPassword,
    [switch]$ApplyToCybnexisLocal
)

$ErrorActionPreference = 'Stop'

if ($UseEmptyPassword -and $UseProtectedPassword) {
    throw 'Choose either -UseEmptyPassword or -UseProtectedPassword, not both.'
}

$jarPath = Join-Path $PSScriptRoot 'target\cybnexis-central-service-0.1.0-SNAPSHOT.jar'
if (-not (Test-Path -LiteralPath $jarPath -PathType Leaf)) {
    throw "Central-service JAR not found at '$jarPath'. Build the central service first."
}

$trustStorePath = Join-Path $env:LOCALAPPDATA 'CYBNEXIS\home-telemetry\certs\mysql-ca-truststore.jks'
if (-not (Test-Path -LiteralPath $trustStorePath -PathType Leaf)) {
    throw "MySQL Java truststore not found at '$trustStorePath'."
}

$java = Get-Command java.exe -ErrorAction Stop
$securePassword = $null
$passwordText = $null
if (-not $ApplyToCybnexisLocal) {
    $confirmation = Read-Host 'This applies Flyway migrations V1-V5 to 127.0.0.1:3306/cybnexis_local without starting an HTTP listener. Type APPLY to continue'
    if ($confirmation -cne 'APPLY') {
        throw 'Migration cancelled.'
    }
}

$passwordPointer = [IntPtr]::Zero
if ($UseProtectedPassword) {
    $protectedPasswordPath = Join-Path $env:LOCALAPPDATA 'cybnexis-local-db.dpapi'
    if (-not (Test-Path -LiteralPath $protectedPasswordPath -PathType Leaf)) {
        throw "Protected CYBNEXIS database password not found at '$protectedPasswordPath'."
    }
    $protectedPassword = [System.IO.File]::ReadAllText($protectedPasswordPath).Trim()
    $securePassword = ConvertTo-SecureString $protectedPassword
    $protectedPassword = $null
    if ($null -eq $securePassword -or $securePassword.Length -eq 0) {
        throw 'The protected CYBNEXIS database password is empty.'
    }
} elseif ($UseEmptyPassword) {
    $passwordText = ''
} else {
    $securePassword = Read-Host 'cybnexis_local database password' -AsSecureString
    if ($null -eq $securePassword -or $securePassword.Length -eq 0) {
        if ($null -ne $securePassword) {
            $securePassword.Dispose()
        }
        throw 'A non-empty database password is required; use -UseEmptyPassword only when explicitly intended.'
    }
}

$jdbcUrl = 'jdbc:mysql://127.0.0.1:3306/cybnexis_local?serverTimezone=UTC&sslMode=VERIFY_IDENTITY&useUnicode=true&characterEncoding=UTF-8'
$startInfo = $null
$childEnvironment = $null
$process = $null
$processStarted = $false
try {
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $java.Source
    $startInfo.WorkingDirectory = $PSScriptRoot
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $false
    $startInfo.Arguments = '-Djavax.net.ssl.trustStore="' + $trustStorePath + '" -Djavax.net.ssl.trustStoreType=JKS -jar "' + $jarPath + '" --cybnexis.flyway-only'

    $childEnvironment = $startInfo.EnvironmentVariables
    foreach ($name in @(
        'SPRING_DATASOURCE_URL',
        'SPRING_DATASOURCE_USERNAME',
        'SPRING_DATASOURCE_PASSWORD',
        'SPRING_FLYWAY_ENABLED',
        'SPRING_FLYWAY_LOCATIONS',
        'SPRING_FLYWAY_BASELINE_ON_MIGRATE',
        'SPRING_FLYWAY_CLEAN_DISABLED',
        'SPRING_FLYWAY_OUT_OF_ORDER',
        'SPRING_APPLICATION_JSON',
        'JAVA_TOOL_OPTIONS',
        'JDK_JAVA_OPTIONS',
        '_JAVA_OPTIONS'
    )) {
        [void]$childEnvironment.Remove($name)
    }
    $childEnvironment['CYBNEXIS_DATABASE_URL'] = $jdbcUrl
    $childEnvironment['CYBNEXIS_DATABASE_USERNAME'] = 'cybnexis_local'
    $childEnvironment['CYBNEXIS_DEPLOYMENT_ID'] = 'local-dev'

    if ($null -ne $securePassword) {
        $passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
        $passwordText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
    }
    $childEnvironment['CYBNEXIS_DATABASE_PASSWORD'] = $passwordText

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw 'The central-service process did not start.'
    }
    $processStarted = $true
    Write-Output "Flyway-only process PID: $($process.Id)"

    if ($null -ne $childEnvironment) {
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_PASSWORD')
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_URL')
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_USERNAME')
    }
    $passwordText = $null
    if ($null -ne $securePassword) {
        $securePassword.Dispose()
        $securePassword = $null
    }

    $process.WaitForExit()
    if ($process.ExitCode -ne 0) {
        throw "The central-service process exited with code $($process.ExitCode). Review its startup output; do not retry with guessed credentials."
    }
} finally {
    if ($null -ne $passwordPointer -and $passwordPointer -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
    }
    $passwordText = $null
    if ($null -ne $securePassword) {
        $securePassword.Dispose()
    }
    if ($null -ne $childEnvironment) {
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_PASSWORD')
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_URL')
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_USERNAME')
    }
    if ($null -ne $process -and $processStarted) {
        if (-not $process.HasExited) {
            $process.Kill()
            $process.WaitForExit()
        }
    }
    if ($null -ne $process) {
        $process.Dispose()
    }
}
