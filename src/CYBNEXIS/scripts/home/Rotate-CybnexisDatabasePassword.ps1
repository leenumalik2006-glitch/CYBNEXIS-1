[CmdletBinding()]
param(
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'

$driverPath = Join-Path $env:USERPROFILE '.m2\repository\com\mysql\mysql-connector-j\9.1.0\mysql-connector-j-9.1.0.jar'
$secretPath = Join-Path $env:LOCALAPPDATA 'cybnexis-local-db.dpapi'
$trustStorePath = Join-Path $env:LOCALAPPDATA 'CYBNEXIS\home-telemetry\certs\mysql-ca-truststore.jks'
$java = Get-Command java.exe -ErrorAction Stop
$javac = Get-Command javac.exe -ErrorAction Stop

foreach ($requiredPath in @($driverPath, $trustStorePath)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required path not found: $requiredPath"
    }
}

if (-not $Apply) {
    Write-Output 'Preflight passed. No database or credential changes were made.'
    Write-Output 'Rerun with -Apply to rotate only cybnexis_local@localhost and update its DPAPI file.'
    return
}

$source = @'
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;

public final class RotateCybnexisDatabasePassword {
    public static void main(String[] args) {
        String rootPassword = System.getenv("CYBNEXIS_MYSQL_ROOT_PASSWORD");
        String newPassword = System.getenv("CYBNEXIS_NEW_DATABASE_PASSWORD");
        String trustStore = System.getenv("CYBNEXIS_MYSQL_TRUSTSTORE");
        if (rootPassword == null || rootPassword.isEmpty()
                || newPassword == null || newPassword.isEmpty()
                || trustStore == null || trustStore.isEmpty()) {
            System.err.println("FAIL: Required local credential or truststore input is missing.");
            System.exit(2);
        }

        System.setProperty("javax.net.ssl.trustStore", trustStore);
        System.setProperty("javax.net.ssl.trustStoreType", "JKS");

        String url = "jdbc:mysql://127.0.0.1:3306/mysql"
            + "?serverTimezone=UTC&sslMode=VERIFY_IDENTITY&useUnicode=true&characterEncoding=UTF-8";
        Properties properties = new Properties();
        properties.setProperty("user", "root");
        properties.setProperty("password", rootPassword);

        try (Connection connection = java.sql.DriverManager.getConnection(url, properties)) {
            try (PreparedStatement accountCheck = connection.prepareStatement(
                    "SELECT 1 FROM mysql.user WHERE User = ? AND Host = ?")) {
                accountCheck.setString(1, "cybnexis_local");
                accountCheck.setString(2, "localhost");
                try (ResultSet result = accountCheck.executeQuery()) {
                    if (!result.next()) {
                        throw new SQLException("Expected local database account is absent.");
                    }
                }
            }

            try (PreparedStatement databaseCheck = connection.prepareStatement(
                    "SELECT 1 FROM information_schema.schemata WHERE schema_name = ?")) {
                databaseCheck.setString(1, "cybnexis_local");
                try (ResultSet result = databaseCheck.executeQuery()) {
                    if (!result.next()) {
                        throw new SQLException("Expected CYBNEXIS database is absent.");
                    }
                }
            }

            try (Statement statement = connection.createStatement()) {
                statement.execute(
                    "ALTER USER 'cybnexis_local'@'localhost' IDENTIFIED BY '" + newPassword + "'");
            }
            System.out.println("PASS: CYBNEXIS local database credential rotated; secret not displayed.");
        } catch (SQLException exception) {
            System.err.printf(
                "FAIL: Credential rotation was not confirmed; SQLState=%s; vendorCode=%d.%n",
                exception.getSQLState(), exception.getErrorCode());
            System.exit(3);
        }
    }
}
'@

$temporaryDirectory = Join-Path $env:TEMP ('cybnexis-db-password-' + [Guid]::NewGuid().ToString('N'))
$sourcePath = Join-Path $temporaryDirectory 'RotateCybnexisDatabasePassword.java'
$rootPassword = $null
$newPassword = $null
$rootPasswordPointer = [IntPtr]::Zero
$newPasswordPointer = [IntPtr]::Zero
$rootPasswordText = $null
$newPasswordText = $null
$randomBytes = $null
$randomGenerator = $null
$rootSecurePassword = $null
$newSecurePassword = $null
$startInfo = $null
$childEnvironment = $null
$process = $null
$processStarted = $false
$tempCreated = $false

try {
    $rootSecurePassword = Read-Host 'MySQL root password (local secure prompt)' -AsSecureString
    if ($null -eq $rootSecurePassword -or $rootSecurePassword.Length -eq 0) {
        throw 'A non-empty MySQL root password is required.'
    }

    $alphabet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*_-+='
    $randomBytes = New-Object byte[] 48
    $randomGenerator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $randomGenerator.GetBytes($randomBytes)
    $newSecurePassword = New-Object System.Security.SecureString
    for ($index = 0; $index -lt $randomBytes.Length; $index++) {
        $newSecurePassword.AppendChar($alphabet[$randomBytes[$index] % $alphabet.Length])
    }
    $newSecurePassword.MakeReadOnly()
    [Array]::Clear($randomBytes, 0, $randomBytes.Length)
    $randomBytes = $null

    if (Test-Path -LiteralPath $temporaryDirectory) {
        throw 'Temporary credential-helper directory unexpectedly already exists.'
    }
    New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
    $tempCreated = $true
    [System.IO.File]::WriteAllText($sourcePath, $source, [System.Text.Encoding]::ASCII)

    & $javac.Source -encoding UTF-8 -classpath $driverPath -d $temporaryDirectory $sourcePath
    if ($LASTEXITCODE -ne 0) {
        throw "The local credential helper failed to compile (exit code $LASTEXITCODE)."
    }

    $rootPasswordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($rootSecurePassword)
    $rootPasswordText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($rootPasswordPointer)
    $newPasswordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($newSecurePassword)
    $newPasswordText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($newPasswordPointer)

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $java.Source
    $startInfo.WorkingDirectory = $temporaryDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $false
    $startInfo.Arguments = '-classpath "' + $temporaryDirectory + ';' + $driverPath + '" RotateCybnexisDatabasePassword'

    $childEnvironment = $startInfo.EnvironmentVariables
    foreach ($name in @(
        'JAVA_TOOL_OPTIONS',
        'JDK_JAVA_OPTIONS',
        '_JAVA_OPTIONS',
        'CYBNEXIS_MYSQL_ROOT_PASSWORD',
        'CYBNEXIS_NEW_DATABASE_PASSWORD',
        'CYBNEXIS_MYSQL_TRUSTSTORE'
    )) {
        [void]$childEnvironment.Remove($name)
    }
    $childEnvironment['CYBNEXIS_MYSQL_ROOT_PASSWORD'] = $rootPasswordText
    $childEnvironment['CYBNEXIS_NEW_DATABASE_PASSWORD'] = $newPasswordText
    $childEnvironment['CYBNEXIS_MYSQL_TRUSTSTORE'] = $trustStorePath

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw 'The local credential helper did not start.'
    }
    $processStarted = $true

    [void]$childEnvironment.Remove('CYBNEXIS_MYSQL_ROOT_PASSWORD')
    [void]$childEnvironment.Remove('CYBNEXIS_NEW_DATABASE_PASSWORD')
    [void]$childEnvironment.Remove('CYBNEXIS_MYSQL_TRUSTSTORE')
    $rootPasswordText = $null
    $newPasswordText = $null

    if ($null -ne $rootSecurePassword) {
        $rootSecurePassword.Dispose()
        $rootSecurePassword = $null
    }

    $process.WaitForExit()
    if ($process.ExitCode -ne 0) {
        throw "MySQL rejected the credential rotation or a prerequisite check failed (exit code $($process.ExitCode)). The DPAPI file was not changed."
    }

    $protectedPassword = ConvertFrom-SecureString $newSecurePassword
    try {
        [System.IO.File]::WriteAllText($secretPath, $protectedPassword)
    } catch {
        throw "MySQL password was rotated but DPAPI persistence failed at '$secretPath'. Rerun this helper to rotate and save again. $($_.Exception.Message)"
    } finally {
        $protectedPassword = $null
    }
    Write-Output "DPAPI credential updated at: $secretPath"
} catch {
    throw $_
} finally {
    if ($null -ne $process -and $processStarted) {
        if (-not $process.HasExited) {
            $process.Kill()
            $process.WaitForExit()
        }
    }
    if ($null -ne $process) {
        $process.Dispose()
    }
    if ($null -ne $childEnvironment) {
        [void]$childEnvironment.Remove('CYBNEXIS_MYSQL_ROOT_PASSWORD')
        [void]$childEnvironment.Remove('CYBNEXIS_NEW_DATABASE_PASSWORD')
        [void]$childEnvironment.Remove('CYBNEXIS_MYSQL_TRUSTSTORE')
    }
    if ($rootPasswordPointer -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($rootPasswordPointer)
    }
    if ($newPasswordPointer -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($newPasswordPointer)
    }
    if ($null -ne $rootSecurePassword) {
        $rootSecurePassword.Dispose()
    }
    if ($null -ne $newSecurePassword) {
        $newSecurePassword.Dispose()
    }
    if ($null -ne $randomBytes) {
        [Array]::Clear($randomBytes, 0, $randomBytes.Length)
    }
    if ($null -ne $randomGenerator) {
        $randomGenerator.Dispose()
    }
    $rootPasswordText = $null
    $newPasswordText = $null
    if ($tempCreated -and (Test-Path -LiteralPath $temporaryDirectory -PathType Container)) {
        Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
    }
}
