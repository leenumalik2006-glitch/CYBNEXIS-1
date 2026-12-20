param(
    [switch]$UseEmptyPassword,
    [switch]$UseProtectedPassword
)

$ErrorActionPreference = 'Stop'

if ($UseEmptyPassword -and $UseProtectedPassword) {
    throw 'Choose either -UseEmptyPassword or -UseProtectedPassword, not both.'
}

$driverPath = Join-Path $env:USERPROFILE '.m2\repository\com\mysql\mysql-connector-j\9.1.0\mysql-connector-j-9.1.0.jar'
if (-not (Test-Path -LiteralPath $driverPath -PathType Leaf)) {
    throw "MySQL Connector/J 9.1.0 not found at '$driverPath'."
}

$java = Get-Command java.exe -ErrorAction Stop
$javac = Get-Command javac.exe -ErrorAction Stop
$tempPath = Join-Path $env:TEMP ('cybnexis-mariadb-readonly-' + [Guid]::NewGuid().ToString('N'))
$sourcePath = Join-Path $tempPath 'MariaDbReadOnlyProbe.java'
$source = @'
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public final class MariaDbReadOnlyProbe {
    public static void main(String[] args) {
        String password = System.getenv("CYBNEXIS_DATABASE_PASSWORD");
        String url = System.getenv("CYBNEXIS_DATABASE_URL");
        String username = System.getenv("CYBNEXIS_DATABASE_USERNAME");

        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
            try (Connection connection = DriverManager.getConnection(url, username, password)) {
                connection.setReadOnly(true);
                try (Statement statement = connection.createStatement();
                     ResultSet result = statement.executeQuery(
                         "SELECT USER(), CURRENT_USER(), DATABASE(), VERSION()")) {
                    if (!result.next()) {
                        throw new SQLException("Read-only verification query returned no row");
                    }
                    String presentedIdentity = result.getString(1);
                    String matchedAccount = result.getString(2);
                    String database = result.getString(3);
                    String serverVersion = result.getString(4);
                    if (!"cybnexis_local".equals(database)) {
                        throw new SQLException("Connected to unexpected database: " + database);
                    }
                    System.out.printf(
                        "PASS: JDBC authentication and database selection succeeded; USER()=%s; CURRENT_USER()=%s; DATABASE()=%s; VERSION()=%s%n",
                        presentedIdentity, matchedAccount, database, serverVersion);
                }
            }
        } catch (SQLException exception) {
            String message = exception.getMessage();
            if (message != null && password != null && !password.isEmpty()) {
                message = message.replace(password, "<redacted>");
            }
            System.err.printf(
                "FAIL: JDBC connection/query failed; SQLState=%s; vendorCode=%d; error=%s%n",
                exception.getSQLState(), exception.getErrorCode(), message);
            Throwable cause = exception.getCause();
            int causeDepth = 0;
            while (cause != null && causeDepth < 8) {
                causeDepth++;
                String causeMessage = cause.getMessage();
                if (causeMessage != null && password != null && !password.isEmpty()) {
                    causeMessage = causeMessage.replace(password, "<redacted>");
                }
                System.err.printf("CAUSE: %s: %s%n", cause.getClass().getName(), causeMessage);
                cause = cause.getCause();
            }
            if (cause != null) {
                System.err.println("CAUSE: remaining nested causes omitted");
            }
            System.exit(2);
        } catch (ClassNotFoundException exception) {
            System.err.println("FAIL: MySQL Connector/J driver class was not found.");
            System.exit(4);
        }
    }
}
'@

$securePassword = $null
$passwordPointer = [IntPtr]::Zero
$passwordText = $null
$startInfo = $null
$childEnvironment = $null
$process = $null
$processStarted = $false
$tempCreated = $false

try {
    if (Test-Path -LiteralPath $tempPath) {
        throw 'Temporary probe directory unexpectedly already exists.'
    }
    New-Item -ItemType Directory -Path $tempPath | Out-Null
    $tempCreated = $true
    [System.IO.File]::WriteAllText($sourcePath, $source, [System.Text.Encoding]::ASCII)

    & $javac.Source -encoding UTF-8 -classpath $driverPath -d $tempPath $sourcePath
    if ($LASTEXITCODE -ne 0) {
        throw "The temporary read-only JDBC probe failed to compile (exit code $LASTEXITCODE)."
    }

    $jdbcUrl = 'jdbc:mysql://127.0.0.1:3306/cybnexis_local?serverTimezone=UTC&sslMode=VERIFY_IDENTITY&useUnicode=true&characterEncoding=UTF-8'
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $java.Source
    $startInfo.WorkingDirectory = $tempPath
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $false
    $startInfo.Arguments = '-classpath "' + $tempPath + ';' + $driverPath + '" MariaDbReadOnlyProbe'

    $childEnvironment = $startInfo.EnvironmentVariables
    $childEnvironment['CYBNEXIS_DATABASE_URL'] = $jdbcUrl
    $childEnvironment['CYBNEXIS_DATABASE_USERNAME'] = 'cybnexis_local'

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
            throw 'A non-empty database password is required; use -UseEmptyPassword only when explicitly intended.'
        }
    }

    if ($null -ne $securePassword) {
        $passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
        $passwordText = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
    }

    $childEnvironment['CYBNEXIS_DATABASE_PASSWORD'] = $passwordText

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw 'The read-only JDBC probe process did not start.'
    }
    $processStarted = $true

    [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_URL')
    [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_USERNAME')
    [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_PASSWORD')
    $passwordText = $null
    if ($null -ne $securePassword) {
        $securePassword.Dispose()
        $securePassword = $null
    }

    $process.WaitForExit()
    if ($process.ExitCode -ne 0) {
        throw "Read-only JDBC probe failed with exit code $($process.ExitCode). Use the sanitized JDBC error above."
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
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_URL')
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_USERNAME')
        [void]$childEnvironment.Remove('CYBNEXIS_DATABASE_PASSWORD')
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
    if ($tempCreated -and (Test-Path -LiteralPath $tempPath -PathType Container)) {
        Remove-Item -LiteralPath $tempPath -Recurse -Force
    }
}
