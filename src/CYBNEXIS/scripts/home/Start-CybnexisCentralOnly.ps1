[CmdletBinding()]
param(
    [switch]$Apply,
    [string]$Jdk21Home = 'C:\Users\ST-TECH\Tools\jdk-21.0.13.1+2',
    [ValidateRange(1, 300)]
    [int]$StartupTimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$CentralDir = Join-Path $RepoRoot 'central-service'
$CentralJar = Join-Path $CentralDir 'target\cybnexis-central-service-0.1.0-SNAPSHOT.jar'
$Java = Join-Path $Jdk21Home 'bin\java.exe'
$Keytool = Join-Path $Jdk21Home 'bin\keytool.exe'
$CertsDir = Join-Path $env:LOCALAPPDATA 'CYBNEXIS\home-telemetry\certs'
$SecretDir = Join-Path $env:LOCALAPPDATA 'CYBNEXIS\home-telemetry'
$DatabasePasswordPath = Join-Path $env:LOCALAPPDATA 'cybnexis-local-db.dpapi'
$ServerKeyStore = Join-Path $CertsDir 'central-server.p12'
$ClientTrustStore = Join-Path $CertsDir 'central-client-truststore.p12'
$JavaTrustStore = Join-Path $CertsDir 'mysql-ca-truststore.jks'
$ServerPasswordPath = Join-Path $SecretDir 'central-keystore-password.dpapi'
$TrustPasswordPath = Join-Path $SecretDir 'central-truststore-password.dpapi'
$CentralCa = Join-Path $CertsDir 'home-local-ca.cer'
$OpenSsl = 'C:\Program Files\Git\usr\bin\openssl.exe'
$LogDir = Join-Path $SecretDir 'logs'

foreach ($path in @(
    $Java, $Keytool, $CentralJar, $ServerKeyStore, $ClientTrustStore,
    $JavaTrustStore, $DatabasePasswordPath, $ServerPasswordPath,
    $TrustPasswordPath, $CentralCa, $OpenSsl
)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required local file is missing: $path"
    }
}

$previousErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $javaVersion = (& $Java -version 2>&1 | Out-String)
    $javaVersionExitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $previousErrorActionPreference
}
if ($javaVersionExitCode -ne 0 -or $javaVersion -notmatch 'version "21\.') {
    throw "The selected Java executable is not a working JDK 21 runtime: $Java"
}

function Test-LoopbackTcpPort {
    param([Parameter(Mandatory = $true)][int]$Port)

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $result = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $result.AsyncWaitHandle.WaitOne(1500, $false)) {
            return $false
        }
        $client.EndConnect($result)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Test-CentralHttpsReadiness {
    if (-not (Test-LoopbackTcpPort -Port 8445)) {
        return $false
    }

    $request = "GET /api/v1/health/ready HTTP/1.1`r`nHost: 127.0.0.1`r`nConnection: close`r`n`r`n"
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $response = $request | & $OpenSsl s_client -connect 127.0.0.1:8445 `
            -servername 127.0.0.1 -verify_ip 127.0.0.1 -CAfile $CentralCa `
            -verify_return_error -quiet 2>$null
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    return ($exitCode -eq 0 -and (($response -join "`n") -match 'HTTP/1\.[01] 200'))
}

function Assert-LoopbackListener {
    param([Parameter(Mandatory = $true)][int]$Port)

    $listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen `
        -ErrorAction SilentlyContinue)
    if ($listeners.Count -eq 0) {
        throw "No TCP listener was found on port $Port."
    }

    $nonLoopback = @($listeners | Where-Object {
        $_.LocalAddress -notin @('127.0.0.1', '::1')
    })
    if ($nonLoopback.Count -gt 0) {
        $addresses = ($nonLoopback | Select-Object -ExpandProperty LocalAddress `
            -Unique) -join ', '
        throw "Port $Port is bound beyond loopback ($addresses); refusing to continue."
    }
}

function Read-DpapiSecret {
    param([Parameter(Mandatory = $true)][string]$Path)

    $secure = ConvertTo-SecureString (Get-Content -LiteralPath $Path -Raw).Trim()
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
        $secure.Dispose()
    }
}

function Test-Pkcs12Password {
    param(
        [Parameter(Mandatory = $true)][string]$StorePath,
        [Parameter(Mandatory = $true)][string]$PasswordPath
    )

    $envName = 'CYBNEXIS_LOCAL_STORE_PASSWORD'
    $oldValue = [Environment]::GetEnvironmentVariable($envName, 'Process')
    try {
        [Environment]::SetEnvironmentVariable(
            $envName, (Read-DpapiSecret -Path $PasswordPath), 'Process')
        $null = & $Keytool -list -keystore $StorePath -storetype PKCS12 `
            -storepass:env $envName 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "Could not validate the protected password for: $StorePath"
        }
    } finally {
        [Environment]::SetEnvironmentVariable($envName, $oldValue, 'Process')
    }
}

Assert-LoopbackListener -Port 3306
Assert-LoopbackListener -Port 8443
if (-not (Test-LoopbackTcpPort -Port 3306)) {
    throw 'MySQL is not reachable at the configured loopback address 127.0.0.1:3306.'
}
if (-not (Test-LoopbackTcpPort -Port 8443)) {
    throw 'Keycloak is not reachable at the configured loopback address 127.0.0.1:8443.'
}

$centralListeners = @(Get-NetTCPConnection -LocalPort 8445 -State Listen `
    -ErrorAction SilentlyContinue)
if ($centralListeners.Count -gt 0) {
    $addresses = ($centralListeners | Select-Object -ExpandProperty LocalAddress `
        -Unique) -join ', '
    if (@($centralListeners | Where-Object {
        $_.LocalAddress -ne '127.0.0.1'
    }).Count -gt 0) {
        throw "Port 8445 has a non-loopback listener ($addresses); refusing to connect or start another Central process."
    }
    if (Test-CentralHttpsReadiness) {
        Write-Output 'Central is already listening on 127.0.0.1:8445 and passed verified HTTPS readiness.'
        Write-Output 'No second process was started.'
        return
    }
    throw 'Port 8445 is occupied, but Central did not pass verified HTTPS readiness; refusing to start another process.'
}

Test-Pkcs12Password -StorePath $ServerKeyStore -PasswordPath $ServerPasswordPath
Test-Pkcs12Password -StorePath $ClientTrustStore -PasswordPath $TrustPasswordPath

Write-Output 'Preflight passed.'
Write-Output 'Central will bind only to 127.0.0.1:8445 with HTTPS and optional client-certificate authentication.'
Write-Output 'MySQL uses 127.0.0.1:3306 with sslMode=VERIFY_IDENTITY; OIDC uses the verified localhost Keycloak issuer.'
Write-Output 'No collector, observer, firewall rule, or LAN listener will be started or changed.'

if (-not $Apply) {
    Write-Output 'No process was started. Rerun with -Apply to start Central and verify its HTTPS readiness endpoint.'
    return
}

$dbPassword = Read-DpapiSecret -Path $DatabasePasswordPath
$serverPassword = Read-DpapiSecret -Path $ServerPasswordPath
$trustPassword = Read-DpapiSecret -Path $TrustPasswordPath
$environmentNames = @(
    'CYBNEXIS_DATABASE_URL',
    'CYBNEXIS_DATABASE_USERNAME',
    'CYBNEXIS_DATABASE_PASSWORD',
    'CYBNEXIS_DEPLOYMENT_ID',
    'CYBNEXIS_OIDC_ENABLED',
    'CYBNEXIS_OIDC_ISSUER_URI',
    'CYBNEXIS_OIDC_JWK_SET_URI',
    'CYBNEXIS_OIDC_AUDIENCE',
    'CYBNEXIS_OIDC_ROLE_CLAIM',
    'CYBNEXIS_ALLOWED_SYSLOG_COLLECTOR_IDS',
    'SERVER_SSL_KEY_STORE_PASSWORD',
    'SERVER_SSL_TRUST_STORE_PASSWORD'
)
$previousEnvironment = @{}
foreach ($name in $environmentNames) {
    $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

$runId = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N')
$stdoutLog = Join-Path $LogDir "central-$runId.out.log"
$stderrLog = Join-Path $LogDir "central-$runId.err.log"
$process = $null

try {
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

    $env:CYBNEXIS_DATABASE_URL = 'jdbc:mysql://127.0.0.1:3306/cybnexis_local?serverTimezone=UTC&sslMode=VERIFY_IDENTITY&useUnicode=true&characterEncoding=UTF-8'
    $env:CYBNEXIS_DATABASE_USERNAME = 'cybnexis_local'
    $env:CYBNEXIS_DATABASE_PASSWORD = $dbPassword
    $env:CYBNEXIS_DEPLOYMENT_ID = 'local-dev'
    $env:CYBNEXIS_OIDC_ENABLED = 'true'
    $env:CYBNEXIS_OIDC_ISSUER_URI = 'https://localhost:8443/realms/cybnexis'
    $env:CYBNEXIS_OIDC_JWK_SET_URI = 'https://localhost:8443/realms/cybnexis/protocol/openid-connect/certs'
    $env:CYBNEXIS_OIDC_AUDIENCE = 'cybnexis-central-service'
    $env:CYBNEXIS_OIDC_ROLE_CLAIM = 'groups'
    $env:CYBNEXIS_ALLOWED_SYSLOG_COLLECTOR_IDS = 'home-host-syslog-collector'
    $env:SERVER_SSL_KEY_STORE_PASSWORD = $serverPassword
    $env:SERVER_SSL_TRUST_STORE_PASSWORD = $trustPassword

    $arguments = @(
        '-Xms256m',
        '-Xmx512m',
        "-Djavax.net.ssl.trustStore=$JavaTrustStore",
        '-Djavax.net.ssl.trustStoreType=JKS',
        '-jar',
        $CentralJar,
        '--spring.profiles.active=dev',
        '--cybnexis.deployment.id=local-dev',
        '--server.address=127.0.0.1',
        '--server.port=8445',
        '--server.ssl.enabled=true',
        "--server.ssl.key-store=$ServerKeyStore",
        '--server.ssl.key-store-type=PKCS12',
        "--server.ssl.trust-store=$ClientTrustStore",
        '--server.ssl.trust-store-type=PKCS12',
        '--server.ssl.client-auth=want'
    )

    $process = Start-Process -FilePath $Java -ArgumentList $arguments `
        -WorkingDirectory $CentralDir `
        -RedirectStandardOutput $stdoutLog `
        -RedirectStandardError $stderrLog `
        -WindowStyle Hidden -PassThru
} finally {
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable(
            $name, $previousEnvironment[$name], 'Process')
    }
    $dbPassword = $null
    $serverPassword = $null
    $trustPassword = $null
}

$ready = $false
$deadline = (Get-Date).AddSeconds($StartupTimeoutSeconds)
while ((Get-Date) -lt $deadline) {
    if (-not (Get-Process -Id $process.Id -ErrorAction SilentlyContinue)) {
        throw "Central exited during startup. Review its logs: $stdoutLog and $stderrLog"
    }

    if (Test-CentralHttpsReadiness) {
        $ready = $true
        break
    }
    Start-Sleep -Seconds 2
}

if (-not $ready) {
    throw "Central did not pass the verified HTTPS readiness check within $StartupTimeoutSeconds seconds. Process ID: $($process.Id). Logs: $stdoutLog and $stderrLog"
}

Write-Output "PASS: Central readiness returned HTTP 200 over verified HTTPS at https://127.0.0.1:8445/api/v1/health/ready"
Write-Output "Central process ID: $($process.Id)"
Write-Output "Logs: $stdoutLog ; $stderrLog"
