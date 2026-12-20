# CYBNEXIS Central Service

This is the independently buildable Spring Boot 3 central-service foundation.
It is separate from the existing Java Swing desktop Ant project.

## Requirements

- JDK 21
- Maven 3.9 or later
- No Ant dependency

## Build

From this directory:

```powershell
mvn clean test
mvn clean package
```

The executable JAR is:

```text
target/cybnexis-central-service-0.1.0-SNAPSHOT.jar
```

## Database profiles and Flyway (Step 6)

The `dev` and `test` profiles use isolated H2 databases in MySQL mode and run
Flyway migrations on startup. The default profile is `prod`; it requires an
external MySQL-compatible URL and credentials, validates them, runs migrations,
and requires HTTPS with mutual TLS before the application starts. Select the
`dev` or `test` profile explicitly for local development; those profiles
disable TLS and must not be used for production deployments.

The central-service database is separate from the desktop MySQL database.
`V1__deployment_database_identity.sql` creates only the central deployment
identity marker. Each organization must have its own central-service database.
The configured deployment ID is persisted and checked before startup.

Flyway refuses a nonempty schema without Flyway history; automatic baselining
and `clean` are disabled. Do not point the service at the Swing database or use
baseline/clean/repair to bypass an unknown schema. The production service
requires an existing database/schema; it does not create one.

Development run:

```powershell
java -jar target/cybnexis-central-service-0.1.0-SNAPSHOT.jar --spring.profiles.active=dev
```

For the approved loopback MySQL schema setup, run the migration-only helper
from this directory after packaging:

```powershell
.\Run-MariaDbV4Validation.ps1 -UseProtectedPassword
```

It asks for `APPLY` before changing the schema, uses the user-scoped DPAPI
database password and the strict `VERIFY_IDENTITY` MySQL URL, and invokes the
Flyway-only entry point. It does not start the HTTP server or collectors.

Optional local MySQL override:

```powershell
$env:CYBNEXIS_DATABASE_URL="jdbc:mysql://localhost:3306/cybnexis?sslMode=VERIFY_IDENTITY"
$env:CYBNEXIS_DATABASE_USERNAME="cybnexis_app"
$env:CYBNEXIS_DATABASE_PASSWORD="<secret>"
java -jar target/cybnexis-central-service-0.1.0-SNAPSHOT.jar --spring.profiles.active=dev
```

The MySQL certificate must be trusted by the Java runtime and its SAN must
match `localhost`. Keep `sslMode=VERIFY_IDENTITY`; do not disable TLS
verification to work around a certificate error.

Do not place database passwords in `application*.yml`, source code, or command
line arguments. H2 is a development/test convenience only.

## Local loopback Central runtime

For the verified Windows home setup, `scripts/home/Start-CybnexisCentralOnly.ps1`
preflights the existing JDK 21, local certificates, DPAPI-protected passwords,
and loopback MySQL/Keycloak listeners. Run it from the CYBNEXIS project root:

```powershell
.\scripts\home\Start-CybnexisCentralOnly.ps1
.\scripts\home\Start-CybnexisCentralOnly.ps1 -Apply
```

The first command only performs local preflight checks. The second starts Central alone,
binds HTTPS to `127.0.0.1:8445`, uses the existing MySQL `VERIFY_IDENTITY`
configuration and OIDC issuer, and checks `/api/v1/health/ready` with
certificate-chain and IP-identity verification. It does not start collectors,
observers, change firewall rules, or expose a LAN listener. Runtime logs are
written under `%LOCALAPPDATA%\CYBNEXIS\home-telemetry\logs`.

## Production-style profile

The production profile requires all database variables:

```powershell
$env:CYBNEXIS_DEPLOYMENT_ID="hotel-001"
$env:CYBNEXIS_DATABASE_URL="jdbc:mysql://db.example.internal:3306/cybnexis?sslMode=VERIFY_IDENTITY"
$env:CYBNEXIS_DATABASE_USERNAME="cybnexis_service"
$env:CYBNEXIS_DATABASE_PASSWORD="<secret>"
$env:CYBNEXIS_DATABASE_POOL_MAX="10"
$env:CYBNEXIS_DATABASE_POOL_MIN="2"
$env:CYBNEXIS_SERVICE_PORT="8443"
$env:CYBNEXIS_OIDC_ENABLED="true"
$env:CYBNEXIS_OIDC_ISSUER_URI="https://identity.example.org/realms/cybnexis"
$env:CYBNEXIS_OIDC_JWK_SET_URI="https://identity.example.org/realms/cybnexis/protocol/openid-connect/certs"
$env:CYBNEXIS_OIDC_AUDIENCE="cybnexis-central-service"
$env:CYBNEXIS_OIDC_ROLE_CLAIM="groups"

java -jar target/cybnexis-central-service-0.1.0-SNAPSHOT.jar --spring.profiles.active=prod
```

Production also requires these certificate settings, supplied by the approved
secret/certificate provisioning mechanism (do not put passwords in source,
command-line arguments, or shell history):

- `CYBNEXIS_TLS_KEYSTORE`: PKCS12 server keystore with its private key and
  current server certificate chain.
- `CYBNEXIS_TLS_KEYSTORE_PASSWORD`: keystore/key password.
- `CYBNEXIS_TLS_TRUSTSTORE`: PKCS12 truststore containing the approved client
  certificate trust anchors.
- `CYBNEXIS_TLS_TRUSTSTORE_PASSWORD`: truststore password.

Set protocol-specific collector permissions through approved deployment
configuration:

- `CYBNEXIS_ALLOWED_IPFIX_COLLECTOR_IDS`
- `CYBNEXIS_ALLOWED_NETFLOW_V9_COLLECTOR_IDS`
- `CYBNEXIS_ALLOWED_SYSLOG_COLLECTOR_IDS`

Each value is a comma-separated collector-ID allowlist; an empty or unmatched
allowlist denies that protocol route.

The production profile enables HTTPS and requires a client certificate
(`client-auth=need`). Startup fails if TLS is disabled, client authentication
is optional, either store is missing/invalid, or the configured certificate
material is not current. Configure `CYBNEXIS_CENTRAL_BASE_URL` in every
collector as an `https://` URL. No HTTP listener or downgrade fallback is
provided for protected ingestion. If TLS terminates before this service, that
proxy-to-service path and client identity forwarding require a separately
approved and independently enforced design; caller-supplied identity headers
are not trusted as proof of the original certificate.

Remote database URLs require `sslMode=VERIFY_IDENTITY`. Pool defaults are
maximum 10, minimum idle 2, 5-second connection acquisition timeout,
2-second validation timeout, and 30-minute maximum lifetime. Pool sizes may
be overridden with `CYBNEXIS_DATABASE_POOL_MAX` and
`CYBNEXIS_DATABASE_POOL_MIN`.

`CYBNEXIS_DEPLOYMENT_ID` is required in production and must match
`[A-Za-z0-9._-]{1,64}`. The service fails startup if it is missing or invalid.
Development and test profiles use `local-dev` unless explicitly overridden.

## Organization context and security (Step 4)

The service derives its organization/deployment context from the validated
server configuration for each request. Client-supplied organization headers,
query parameters, roles and permissions do not establish or override that
context. The context is request-bound and removed after request processing.
Organization-scoped application services must call
`OrganizationContextProvider.requireCurrent()` and fail closed if no context
is available.

Only `GET /api/v1/health/live` and `GET /api/v1/health/ready` are public. Every
other route is denied by default; anonymous requests receive 401 and even
authenticated requests receive 403 until a route is explicitly authorized.
At the end of Step 4 there was no authentication provider; Step 5 now adds an
optional configured OIDC JWT resource server and `/api/v1/me`. Spring Security's
generated development user, HTTP Basic, and form login remain disabled.

`CentralRole`, `CentralPermission`, and `PermissionAuthorization` define the
least-privilege authorization foundation. Roles must come from a validated
server identity, never from request data. Denials emit structured
security-decision logs through an audit hook; this is not a durable audit
record or replacement for the planned transactional audit module.

## API contracts and OIDC resource-server authentication (Step 5)

The implemented versioned API currently contains only:

- `GET /api/v1/health/live` — public process liveness.
- `GET /api/v1/health/ready` — public dependency readiness.
- `GET /api/v1/me` — authenticated caller's opaque token subject and mapped
  CYBNEXIS roles; returns no raw token claims.

OpenAPI contract: `docs/api/v1/openapi.yaml`. No collection endpoint exists, so
no pagination/filtering request parameters are currently accepted. Future
endpoints remain denied until explicitly authorized.

OIDC bearer validation is disabled by default. When enabled, the server uses
Spring Security OAuth2 Resource Server with Nimbus JWT/JWK verification. It
requires trusted HTTPS issuer and JWK Set URIs, an audience, a signed JWT, a
valid issuer, a matching audience, valid timestamps, and nonblank `sub` plus
required `exp` claims. The configured `groups` claim is mapped only when values
exactly match known `CentralRole` names; unknown values grant no role. Client
headers cannot grant roles or change deployment context.

Set `CYBNEXIS_OIDC_ENABLED=true` only after configuring and verifying the
organization's real identity provider. Missing or invalid enabled configuration
prevents startup. If OIDC is disabled, `/api/v1/me` remains inaccessible (401)
and every other non-health route remains denied. The supplied test suite uses
an isolated generated RSA key pair and a test decoder; it does not prove a real
provider or remote JWK endpoint is working.

This service is a resource server, not an authorization server or desktop OIDC
client. The CYBNEXIS desktop uses its configured OIDC Authorization Code + PKCE
flow and does not use local database accounts or the legacy Swing login dialog.

## Health endpoints

Liveness:

```text
GET /api/v1/health/live
```

Readiness:

```text
GET /api/v1/health/ready
```

Readiness reports `NOT_CONFIGURED` when no database URL is configured and can
still return process-ready in the base configuration. In the development and
test profiles, an H2 datasource is configured and availability is tested.
In production, database ping failure returns HTTP 503.
With a configured profile, Flyway validation/migration and deployment identity
verification must also succeed before the application accepts requests.

Example:

```powershell
curl.exe --cacert <central-ca.pem> --cert <approved-client.pem> --key <client-key.pem> `
  -i https://central.example.internal:8443/api/v1/health/live
curl.exe --cacert <central-ca.pem> --cert <approved-client.pem> --key <client-key.pem> `
  -i https://central.example.internal:8443/api/v1/health/ready
```

## Correlation IDs

Every response includes `X-Correlation-ID`. A supplied safe header value is
preserved; otherwise the service generates a UUID.

## Error format

API errors use:

```json
{
  "error": {
    "code": "NOT_FOUND",
    "message": "A safe public message.",
    "correlationId": "uuid",
    "timestamp": "2026-01-01T00:00:00Z",
    "details": []
  }
}
```

Internal exception details and database credentials are not returned.

## Step 8 event processing

The service accepts normalized `NETWORK_FLOW` and `SYSLOG` event DTOs through:

- `POST /api/v1/events`
- `POST /api/v1/events/single`
- `GET /api/v1/events`
- `GET /api/v1/events/{id}`

Accepted events are persisted in Flyway V3 and processed by a bounded
database-backed worker foundation with deterministic rules. No IPFIX, NetFlow
v9, production Syslog listener, packet capture, or real protocol collector is
implemented.

## Scope limitations

The central-service foundation does not implement:

- API domain modules beyond health and the current-identity contract.
- Persistent users, roles, audit events, incidents, evidence, alerts, or events.
- Network collectors.
- IPFIX, NetFlow v9 or Syslog.
- Network scanning.
- Firewall automation.

Step 4 added organization context and authorization scaffolding. Step 5 added
optional JWT access-token validation and the current-identity API. Step 6 adds
the Flyway/Hikari/JDBC foundation and deployment database binding, but no real
identity provider, desktop PKCE flow, persistent audit storage, or
organization-scoped domain repositories. Step 7 adds incident, alert, and audit
domain repositories/APIs. Evidence storage, detection, event ingestion,
collectors, and desktop PKCE migration remain outside implementation.

Step 7 endpoints:

- `GET|POST /api/v1/incidents`
- `GET /api/v1/incidents/{id}`
- `PATCH /api/v1/incidents/{id}/status`
- `POST /api/v1/incidents/{incidentId}/alerts`
- `GET /api/v1/alerts`
- `GET /api/v1/alerts/{id}`
- `PATCH /api/v1/alerts/{id}/status`
- `GET /api/v1/audit-events`
