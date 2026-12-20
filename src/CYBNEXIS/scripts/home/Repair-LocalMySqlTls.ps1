[CmdletBinding()]
param(
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

$mysqlRoot = 'C:\ProgramData\MySQL\MySQL Server 8.4'
$dataDirectory = Join-Path $mysqlRoot 'Data'
$mysqlIni = Join-Path $mysqlRoot 'my.ini'
$tlsDirectory = Join-Path $dataDirectory 'cybnexis-tls'
$mysqlCa = Join-Path $dataDirectory 'ca.pem'
$mysqlCaKey = Join-Path $dataDirectory 'ca-key.pem'
$serverKey = Join-Path $tlsDirectory 'mysql-server-key.pem'
$serverCert = Join-Path $tlsDirectory 'mysql-server-cert.pem'
$serverCsr = Join-Path $tlsDirectory 'mysql-server.csr'
$serverExtensions = Join-Path $tlsDirectory 'mysql-server-extensions.cnf'
$trustDirectory = Join-Path $env:LOCALAPPDATA 'CYBNEXIS\home-telemetry\certs'
$trustStore = Join-Path $trustDirectory 'mysql-ca-truststore.jks'
$keycloakCa = Join-Path $env:LOCALAPPDATA 'CYBNEXIS\identity\cybnexis-local-ca.cer'
$probeScript = Join-Path $PSScriptRoot '..\..\central-service\Test-MariaDbReadOnlyConnection.ps1'
$openSsl = 'C:\Program Files\Git\usr\bin\openssl.exe'
$keytool = Join-Path $env:USERPROFILE 'Tools\jdk-21.0.13.1+2\bin\keytool.exe'
$serviceName = 'MySQL84'

foreach ($requiredPath in @($dataDirectory, $mysqlIni, $mysqlCa, $mysqlCaKey,
        $trustDirectory, $keycloakCa, $probeScript, $openSsl, $keytool)) {
    if (-not (Test-Path -LiteralPath $requiredPath)) {
        throw "Required path not found: $requiredPath"
    }
}

if (Test-Path -LiteralPath $tlsDirectory) {
    throw "Refusing to overwrite existing TLS directory: $tlsDirectory"
}
if (Test-Path -LiteralPath $trustStore) {
    throw "Refusing to overwrite existing truststore: $trustStore"
}

$iniText = [System.IO.File]::ReadAllText($mysqlIni)
if ($iniText -match '(?im)^\s*ssl-(ca|cert|key)\s*=') {
    throw 'my.ini already contains an active SSL certificate setting; review it before proceeding.'
}
if ($iniText -notmatch '(?im)^\s*\[mysqld\]\s*$') {
    throw 'my.ini does not contain the expected [mysqld] section.'
}

if (-not $Apply) {
    Write-Output 'Preflight passed. No files or services were changed.'
    Write-Output "Would create new certificate files under: $tlsDirectory"
    Write-Output "Would create a Java truststore at: $trustStore"
    Write-Output "Would append TLS settings to: $mysqlIni"
    Write-Output "Would restart service: $serviceName"
    Write-Output 'Would run the existing read-only JDBC probe with strict VERIFY_IDENTITY TLS.'
    Write-Output 'Rerun with -Apply only from an elevated PowerShell window to perform these approved changes.'
    return
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell window.'
}

$service = Get-Service -Name $serviceName -ErrorAction Stop
if ($service.Status -ne 'Running') {
    throw "The $serviceName service is not running; no TLS files or settings were changed."
}

New-Item -ItemType Directory -Path $tlsDirectory | Out-Null
$aclOutput = (& icacls.exe $tlsDirectory /inheritance:r `
    /grant:r '*S-1-5-18:(OI)(CI)F' `
        '*S-1-5-32-544:(OI)(CI)F' `
        '*S-1-5-20:(OI)(CI)RX' 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) {
    throw "Could not restrict permissions on the new MySQL TLS directory: $aclOutput"
}
$tlsAcl = Get-Acl -LiteralPath $tlsDirectory
$networkServiceSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-20')
$requiredInheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit `
    -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$networkServiceReadRule = $tlsAcl.GetAccessRules(
    $true,
    $true,
    [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.IdentityReference.Value -eq $networkServiceSid.Value -and
        $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
        (($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadAndExecute) -eq
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute) -and
        (($_.InheritanceFlags -band $requiredInheritance) -eq $requiredInheritance)
    }
if (-not $networkServiceReadRule) {
    throw 'MySQL NetworkService read access to the new TLS directory could not be verified.'
}

$extensionConfig = @'
[server_cert]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=@alt_names

[alt_names]
DNS.1=localhost
IP.1=127.0.0.1
'@
[System.IO.File]::WriteAllText(
    $serverExtensions,
    $extensionConfig,
    [System.Text.Encoding]::ASCII)

& $openSsl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out $serverKey
if ($LASTEXITCODE -ne 0) {
    throw 'OpenSSL could not generate the new MySQL server key.'
}

& $openSsl req -new -key $serverKey -subj '/CN=localhost' -out $serverCsr
if ($LASTEXITCODE -ne 0) {
    throw 'OpenSSL could not create the new MySQL server certificate request.'
}

$serial = '0x' + [Guid]::NewGuid().ToString('N')
& $openSsl x509 -req -in $serverCsr -CA $mysqlCa -CAkey $mysqlCaKey `
    -set_serial $serial -days 1825 -sha256 -extfile $serverExtensions `
    -extensions server_cert -out $serverCert
if ($LASTEXITCODE -ne 0) {
    throw 'OpenSSL could not sign the new MySQL server certificate with the existing local CA.'
}

$verifyOutput = & $openSsl verify -CAfile $mysqlCa -verify_ip 127.0.0.1 $serverCert 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "The new certificate failed CA or IP identity verification: $verifyOutput"
}
$verifyOutput = & $openSsl verify -CAfile $mysqlCa -verify_hostname localhost $serverCert 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "The new certificate failed CA or DNS identity verification: $verifyOutput"
}

& $keytool -importcert -noprompt -trustcacerts -alias mysql-local-ca `
    -file $mysqlCa -keystore $trustStore -storetype JKS -storepass changeit
if ($LASTEXITCODE -ne 0) {
    throw 'Could not create the Java truststore with the existing MySQL CA.'
}

& $keytool -importcert -noprompt -trustcacerts -alias cybnexis-keycloak-ca `
    -file $keycloakCa -keystore $trustStore -storetype JKS -storepass changeit
if ($LASTEXITCODE -ne 0) {
    throw 'Could not add the existing Keycloak CA to the Java truststore.'
}

$timestamp = Get-Date -Format 'yyyyMMddHHmmss'
$backupPath = "$mysqlIni.cybnexis-$timestamp.bak"
if (Test-Path -LiteralPath $backupPath) {
    throw "Refusing to overwrite existing backup: $backupPath"
}
Copy-Item -LiteralPath $mysqlIni -Destination $backupPath

$sslSettings = @"

# CYBNEXIS local TLS identity; original MySQL-generated certificates are preserved.
[mysqld]
ssl-ca="$($mysqlCa -replace '\\','/')"
ssl-cert="$($serverCert -replace '\\','/')"
ssl-key="$($serverKey -replace '\\','/')"
"@

$iniBytes = [System.IO.File]::ReadAllBytes($mysqlIni)
if ($iniBytes.Length -ge 3 -and $iniBytes[0] -eq 0xEF -and
        $iniBytes[1] -eq 0xBB -and $iniBytes[2] -eq 0xBF) {
    $iniEncoding = New-Object System.Text.UTF8Encoding($false)
} elseif ($iniBytes.Length -ge 2 -and $iniBytes[0] -eq 0xFF -and $iniBytes[1] -eq 0xFE) {
    $iniEncoding = [System.Text.Encoding]::Unicode
} elseif ($iniBytes.Length -ge 2 -and $iniBytes[0] -eq 0xFE -and $iniBytes[1] -eq 0xFF) {
    $iniEncoding = [System.Text.Encoding]::BigEndianUnicode
} else {
    $iniEncoding = [System.Text.Encoding]::Default
}
[System.IO.File]::AppendAllText($mysqlIni, $sslSettings, $iniEncoding)
$configuredHash = (Get-FileHash -LiteralPath $mysqlIni -Algorithm SHA256).Hash

try {
    Restart-Service -Name $serviceName -ErrorAction Stop
    (Get-Service -Name $serviceName -ErrorAction Stop).WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(60))
    if (-not (Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 `
            -LocalPort 3306 -ErrorAction SilentlyContinue)) {
        throw 'MySQL restarted but is not listening on 127.0.0.1:3306.'
    }
} catch {
    $restartFailure = $_.Exception.Message
    $currentHash = (Get-FileHash -LiteralPath $mysqlIni -Algorithm SHA256).Hash
    if ($currentHash -ne $configuredHash) {
        throw "MySQL TLS restart failed ($restartFailure), and my.ini changed again; backup preserved at $backupPath."
    }
    Copy-Item -LiteralPath $backupPath -Destination $mysqlIni -Force
    try {
        Restart-Service -Name $serviceName -ErrorAction Stop
        (Get-Service -Name $serviceName -ErrorAction Stop).WaitForStatus(
            [System.ServiceProcess.ServiceControllerStatus]::Running,
            [TimeSpan]::FromSeconds(60))
    } catch {
        throw "TLS restart failed ($restartFailure); original my.ini was restored from $backupPath, but MySQL did not recover: $($_.Exception.Message)"
    }
    throw "TLS restart failed ($restartFailure); original my.ini was restored from $backupPath. New certificate files remain for inspection."
}

$oldJavaToolOptions = $env:JAVA_TOOL_OPTIONS
$env:JAVA_TOOL_OPTIONS = "-Djavax.net.ssl.trustStore=$trustStore -Djavax.net.ssl.trustStoreType=JKS"
try {
    & $probeScript
    if ($LASTEXITCODE -ne 0) {
        throw 'The read-only JDBC probe failed; inspect its sanitized TLS/database diagnostics above.'
    }
} finally {
    if ($null -eq $oldJavaToolOptions) {
        Remove-Item Env:JAVA_TOOL_OPTIONS -ErrorAction SilentlyContinue
    } else {
        $env:JAVA_TOOL_OPTIONS = $oldJavaToolOptions
    }
}

Write-Output "TLS identity verified; original certificates preserved; my.ini backup: $backupPath"
Write-Output 'The Central service and collectors were not started; no Flyway migrations were run.'
