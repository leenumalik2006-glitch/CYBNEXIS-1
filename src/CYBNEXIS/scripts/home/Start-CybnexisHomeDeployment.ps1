<#
.SYNOPSIS
    Starts the local loopback CYBNEXIS home-telemetry deployment (Option 5: passive host-local Syslog, UNKNOWN provenance).
.DESCRIPTION
    Starts (if not already listening on 127.0.0.1) the Central Service (HTTPS + optional mTLS on 127.0.0.1:8445),
    the Syslog Collector (127.0.0.1:5514 UDP -> mTLS HTTPS), and the passive Host-Local TCP Observer.
    Optionally launches the Java 17 Swing Desktop (-LaunchDesktop) in CENTRAL mode.
    Prerequisites: Local MySQL 8.4 (127.0.0.1:3306) and Keycloak OIDC (https://127.0.0.1:8443) must already be running.
    Zero plaintext secrets are stored in this script; secrets are read from user-scoped DPAPI files or prompted securely.
#>
[CmdletBinding()]
param(
    [string]$DeployDir = 'C:\Tools\cybnexis-home-deploy',
    [string]$Jdk21Home = 'C:\Tools\jdk-21.0.13',
    [string]$Jdk17Home = 'C:\Tools\jdk-17.0.21',
    [string]$OidcCertsDir = 'C:\Tools\cybnexis-dev-oidc\certs',
    [switch]$LaunchDesktop
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Java21 = Join-Path $Jdk21Home 'bin\java.exe'
$Java17 = Join-Path $Jdk17Home 'bin\java.exe'

foreach ($requiredExe in @($Java21, $Java17)) {
    if (-not (Test-Path $requiredExe)) {
        throw "Required Java executable not found: $requiredExe"
    }
}

$CentralJar = Join-Path $RepoRoot 'central-service\target\cybnexis-central-service-0.1.0-SNAPSHOT.jar'
$SyslogJar = Join-Path $RepoRoot 'ipfix-collector\target\cybnexis-ipfix-collector-0.1.0-SNAPSHOT-syslog.jar'
$ObserverJar = Join-Path $RepoRoot 'ipfix-collector\target\cybnexis-ipfix-collector-0.1.0-SNAPSHOT-host-observer.jar'
$DesktopJar = Join-Path $RepoRoot 'dist\CYBNEXIS.jar'

foreach ($jar in @($CentralJar, $SyslogJar, $ObserverJar)) {
    if (-not (Test-Path $jar)) {
        throw "Required build artifact missing: $jar. Rebuild Maven modules first."
    }
}

$LogsDir = Join-Path $DeployDir 'logs'
$SpoolDir = Join-Path $DeployDir 'spool\syslog'
New-Item -ItemType Directory -Force -Path $LogsDir, $SpoolDir | Out-Null

function Get-SecretValue {
    param(
        [Parameter(Mandatory = $true)][string]$DpapiPath,
        [Parameter(Mandatory = $true)][string]$PromptLabel
    )
    if (Test-Path $DpapiPath) {
        $sec = ConvertTo-SecureString (Get-Content $DpapiPath -Raw).Trim()
    } else {
        $sec = Read-Host -Prompt $PromptLabel -AsSecureString
    }
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
        $sec.Dispose()
    }
}

function Test-LoopbackTcpPort([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(750, $false)) {
            $client.EndConnect($ar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

if (-not (Test-LoopbackTcpPort 3306)) {
    throw 'MySQL does not appear to be listening on 127.0.0.1:3306.'
}
if (-not (Test-LoopbackTcpPort 8443)) {
    throw 'Keycloak OIDC does not appear to be listening on 127.0.0.1:8443.'
}

$pidsPath = Join-Path $DeployDir 'pids.json'
$pidRecord = [ordered]@{}

$oidcCredDir = Join-Path $env:LOCALAPPDATA 'cybnexis-oidc'
$dbPass = Get-SecretValue -DpapiPath (Join-Path $env:LOCALAPPDATA 'cybnexis-local-db.dpapi') -PromptLabel 'Enter cybnexis_local MySQL password'
$srvStorePass = Get-SecretValue -DpapiPath (Join-Path $oidcCredDir 'server-keystore.dpapi') -PromptLabel 'Enter central TLS keystore password'
$trustPass = Get-SecretValue -DpapiPath (Join-Path $oidcCredDir 'dev-truststore.dpapi') -PromptLabel 'Enter truststore password'
$colStorePass = Get-SecretValue -DpapiPath (Join-Path $env:LOCALAPPDATA 'cybnexis-home-collector-keystore.dpapi') -PromptLabel 'Enter collector mTLS keystore password'
$spoolKeyHex = Get-SecretValue -DpapiPath (Join-Path $env:LOCALAPPDATA 'cybnexis-home-spool.dpapi') -PromptLabel 'Enter 64-hex EncryptedSpool AES key'

# 1. Start Central Service (127.0.0.1:8445 HTTPS, mTLS want + OIDC)
if (-not (Test-LoopbackTcpPort 8445)) {
    $env:CYBNEXIS_DATABASE_URL = 'jdbc:mysql://127.0.0.1:3306/cybnexis_local?serverTimezone=UTC&sslMode=VERIFY_IDENTITY&useUnicode=true&characterEncoding=UTF-8'
    $env:CYBNEXIS_DATABASE_USERNAME = 'cybnexis_local'
    $env:CYBNEXIS_DATABASE_PASSWORD = $dbPass
    $env:CYBNEXIS_OIDC_ENABLED = 'true'
    $env:CYBNEXIS_OIDC_ISSUER_URI = 'https://localhost:8443/realms/cybnexis'
    $env:CYBNEXIS_OIDC_JWK_SET_URI = 'https://localhost:8443/realms/cybnexis/protocol/openid-connect/certs'
    $env:CYBNEXIS_OIDC_AUDIENCE = 'cybnexis-central-service'
    $env:CYBNEXIS_OIDC_ROLE_CLAIM = 'groups'
    $env:CYBNEXIS_ALLOWED_SYSLOG_COLLECTOR_IDS = 'home-host-syslog-collector'
    $env:SERVER_SSL_KEY_STORE_PASSWORD = $srvStorePass
    $env:SERVER_SSL_TRUST_STORE_PASSWORD = $trustPass

    $centralArgs = @(
        '-Xms256m', '-Xmx512m',
        "-Djavax.net.ssl.trustStore=$(Join-Path $OidcCertsDir 'cybnexis-dev-truststore.jks')",
        '-Djavax.net.ssl.trustStoreType=JKS',
        '-jar', $CentralJar,
        '--spring.profiles.active=dev',
        "--spring.config.additional-location=file:///$($DeployDir -replace '\\','/')/central-home.yml",
        '--cybnexis.deployment.id=local-dev',
        '--server.address=127.0.0.1',
        '--server.port=8445',
        '--server.ssl.enabled=true',
        "--server.ssl.key-store=$(($OidcCertsDir -replace '\\','/'))/cybnexis-oidc-server.p12",
        '--server.ssl.key-store-type=PKCS12',
        "--server.ssl.trust-store=$(($OidcCertsDir -replace '\\','/'))/cybnexis-dev-truststore.p12",
        '--server.ssl.trust-store-type=PKCS12',
        '--server.ssl.client-auth=want'
    )
    $proc = Start-Process -FilePath $Java21 -ArgumentList $centralArgs `
        -WorkingDirectory (Join-Path $RepoRoot 'central-service') `
        -RedirectStandardOutput (Join-Path $LogsDir 'central-service.out.log') `
        -RedirectStandardError (Join-Path $LogsDir 'central-service.err.log') `
        -WindowStyle Hidden -PassThru
    $pidRecord['centralServicePid'] = $proc.Id

    # Wait up to 30s for HTTPS listener
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        if (Test-LoopbackTcpPort 8445) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) {
        throw 'Central Service did not bind 127.0.0.1:8445 within 30 seconds.'
    }
    Write-Output "Started Central Service (PID $($proc.Id)) on https://127.0.0.1:8445"
} else {
    Write-Output 'Central Service already listening on 127.0.0.1:8445'
}

# 2. Start Syslog Collector (127.0.0.1:5514 UDP -> mTLS HTTPS)
$udpListening = [bool](Get-NetUDPEndpoint -LocalPort 5514 -ErrorAction SilentlyContinue)
if (-not $udpListening) {
    $env:CYBNEXIS_SYSLOG_ENABLED = 'true'
    $env:CYBNEXIS_SYSLOG_BIND_ADDRESS = '127.0.0.1'
    $env:CYBNEXIS_SYSLOG_PORT = '5514'
    $env:CYBNEXIS_SYSLOG_SOURCE_ALLOWLIST = '127.0.0.1/32'
    $env:CYBNEXIS_COLLECTOR_ID = 'home-host-syslog-collector'
    $env:CYBNEXIS_DEPLOYMENT_ID = 'local-dev'
    $env:CYBNEXIS_CENTRAL_BASE_URL = 'https://127.0.0.1:8445'
    $env:CYBNEXIS_COLLECTOR_TLS_KEYSTORE = Join-Path $DeployDir 'certs\home-host-syslog-collector.p12'
    $env:CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD = $colStorePass
    $env:CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE = Join-Path $OidcCertsDir 'cybnexis-dev-truststore.p12'
    $env:CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD = $trustPass
    $env:CYBNEXIS_SYSLOG_SPOOL_DIRECTORY = $SpoolDir
    $env:CYBNEXIS_SYSLOG_SPOOL_KEY_HEX = $spoolKeyHex
    $env:CYBNEXIS_SYSLOG_PROVENANCE = 'UNKNOWN'

    $proc = Start-Process -FilePath $Java21 -ArgumentList @('-Xms128m', '-Xmx256m', '-jar', $SyslogJar) `
        -WorkingDirectory $DeployDir `
        -RedirectStandardOutput (Join-Path $LogsDir 'syslog-collector.out.log') `
        -RedirectStandardError (Join-Path $LogsDir 'syslog-collector.err.log') `
        -WindowStyle Hidden -PassThru
    $pidRecord['syslogCollectorPid'] = $proc.Id
    Write-Output "Started Syslog Collector (PID $($proc.Id)) on udp://127.0.0.1:5514"
} else {
    Write-Output 'Syslog Collector already listening on udp://127.0.0.1:5514'
}

# 3. Start Passive Host-Local Telemetry Observer
$env:CYBNEXIS_HOST_OBSERVER_SYSLOG_HOST = '127.0.0.1'
$env:CYBNEXIS_HOST_OBSERVER_SYSLOG_PORT = '5514'
$env:CYBNEXIS_HOST_OBSERVER_INTERVAL_SECONDS = '5'
$env:CYBNEXIS_HOST_OBSERVER_MAX_POLLS = '0'

$obsProc = Start-Process -FilePath $Java21 -ArgumentList @('-Xms64m', '-Xmx128m', '-jar', $ObserverJar) `
    -WorkingDirectory $DeployDir `
    -RedirectStandardOutput (Join-Path $LogsDir 'host-observer.out.log') `
    -RedirectStandardError (Join-Path $LogsDir 'host-observer.err.log') `
    -WindowStyle Hidden -PassThru
$pidRecord['hostObserverPid'] = $obsProc.Id
Write-Output "Started Host-Local Passive TCP Observer (PID $($obsProc.Id))"

# 4. Optional Swing Desktop launch (CENTRAL mode + OIDC PKCE)
if ($LaunchDesktop) {
    if (-not (Test-Path $DesktopJar)) {
        throw "Desktop JAR not found: $DesktopJar. Build with 'ant jar' first."
    }
    $env:CYBNEXIS_BACKEND_MODE = 'CENTRAL'
    $env:CYBNEXIS_CENTRAL_ENABLED = 'true'
    $env:CYBNEXIS_CENTRAL_API_URL = 'https://127.0.0.1:8445'
    $env:CYBNEXIS_OIDC_DESKTOP_ENABLED = 'true'
    $env:CYBNEXIS_OIDC_ISSUER = 'https://localhost:8443/realms/cybnexis'
    $env:CYBNEXIS_OIDC_AUTHORIZATION_ENDPOINT = 'https://localhost:8443/realms/cybnexis/protocol/openid-connect/auth'
    $env:CYBNEXIS_OIDC_TOKEN_ENDPOINT = 'https://localhost:8443/realms/cybnexis/protocol/openid-connect/token'
    $env:CYBNEXIS_OIDC_JWK_SET_URI = 'https://localhost:8443/realms/cybnexis/protocol/openid-connect/certs'
    $env:CYBNEXIS_OIDC_REVOCATION_ENDPOINT = 'https://localhost:8443/realms/cybnexis/protocol/openid-connect/revoke'
    $env:CYBNEXIS_OIDC_CLIENT_ID = 'cybnexis-desktop'
    $env:CYBNEXIS_OIDC_AUDIENCE = 'cybnexis-central-service'
    $env:CYBNEXIS_OIDC_SCOPES = 'openid profile offline_access'
    $env:CYBNEXIS_OIDC_ROLE_CLAIM = 'groups'

    $dtProc = Start-Process -FilePath $Java17 -ArgumentList @(
        "-Djavax.net.ssl.trustStore=$(Join-Path $OidcCertsDir 'cybnexis-dev-truststore.jks')",
        '-Djavax.net.ssl.trustStoreType=JKS',
        '-jar', $DesktopJar
    ) -WorkingDirectory $RepoRoot -PassThru
    $pidRecord['desktopPid'] = $dtProc.Id
    Write-Output "Launched CYBNEXIS Swing Desktop (PID $($dtProc.Id))"
}

# Clear sensitive env vars from current PowerShell session
foreach ($varName in @(
    'CYBNEXIS_DATABASE_PASSWORD', 'SERVER_SSL_KEY_STORE_PASSWORD', 'SERVER_SSL_TRUST_STORE_PASSWORD',
    'CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD', 'CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD',
    'CYBNEXIS_SYSLOG_SPOOL_KEY_HEX'
)) {
    Remove-Item "Env:$varName" -ErrorAction SilentlyContinue
}

$pidRecord | ConvertTo-Json | Set-Content -Path $pidsPath -Encoding UTF8
Write-Output "Saved component PIDs to $pidsPath"
