@echo off
setlocal

set "CYBNEXIS_DIR=%~dp0..\.."
for %%I in ("%CYBNEXIS_DIR%") do set "CYBNEXIS_DIR=%%~fI"

set "JAVA17_GUI=C:\Tools\jdk-17.0.21\bin\javaw.exe"
set "DESKTOP_JAR=%CYBNEXIS_DIR%\dist\CYBNEXIS.jar"
set "TRUSTSTORE=C:\Tools\cybnexis-dev-oidc\certs\cybnexis-dev-truststore.jks"

set "CYBNEXIS_BACKEND_MODE=CENTRAL"
set "CYBNEXIS_CENTRAL_ENABLED=true"
set "CYBNEXIS_CENTRAL_API_URL=https://127.0.0.1:8445"
set "CYBNEXIS_OIDC_DESKTOP_ENABLED=true"
set "CYBNEXIS_OIDC_ISSUER=https://127.0.0.1:8443/realms/cybnexis"
set "CYBNEXIS_OIDC_AUTHORIZATION_ENDPOINT=https://127.0.0.1:8443/realms/cybnexis/protocol/openid-connect/auth"
set "CYBNEXIS_OIDC_TOKEN_ENDPOINT=https://127.0.0.1:8443/realms/cybnexis/protocol/openid-connect/token"
set "CYBNEXIS_OIDC_JWK_SET_URI=https://127.0.0.1:8443/realms/cybnexis/protocol/openid-connect/certs"
set "CYBNEXIS_OIDC_REVOCATION_ENDPOINT=https://127.0.0.1:8443/realms/cybnexis/protocol/openid-connect/revoke"
set "CYBNEXIS_OIDC_CLIENT_ID=cybnexis-desktop"
set "CYBNEXIS_OIDC_AUDIENCE=cybnexis-central-service"
set "CYBNEXIS_OIDC_SCOPES=openid profile offline_access"
set "CYBNEXIS_OIDC_ROLE_CLAIM=groups"

cd /d "%CYBNEXIS_DIR%"
start "CYBNEXIS Desktop" "%JAVA17_GUI%" "-Djavax.net.ssl.trustStore=%TRUSTSTORE%" "-Djavax.net.ssl.trustStoreType=JKS" -jar "%DESKTOP_JAR%"

endlocal
