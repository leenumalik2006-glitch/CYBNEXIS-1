# CYBNEXIS Collector Packages

The collector module shares protocol-neutral ingestion and encrypted-spool
code, while its executable packages select independent protocol entry points.

## Build artifacts

Run from this directory:

```text
mvn clean package
mvn -Pnetflow-v9 package
mvn -Psyslog package
```

The default executable is IPFIX:

```text
target/cybnexis-ipfix-collector-0.1.0-SNAPSHOT.jar
```

The NetFlow v9 profile produces a separately executable dependency-complete
Spring Boot JAR:

```text
target/cybnexis-ipfix-collector-0.1.0-SNAPSHOT-netflow-v9.jar
```

Its manifest main class is
`com.cybnexis.collector.netflowv9.NetflowV9CollectorApplication`.
The Syslog classifier remains
`target/cybnexis-ipfix-collector-0.1.0-SNAPSHOT-syslog.jar`.
Building a profile also leaves the default IPFIX artifact available.

After building the NetFlow v9 profile, the packaged smoke test launches the
classifier JAR directly, sends a synthetic template/data pair over loopback
UDP, verifies the normalized event at a mock central endpoint, and requests a
graceful JVM exit:

```powershell
.\scripts\validate-netflow-v9-package.ps1
```

## NetFlow v9 startup

Set configuration in the service manager or process environment, then launch
the packaged artifact. Do not put credentials in the scripts or command-line
arguments.

Windows:

```powershell
$env:CYBNEXIS_NETFLOWV9_ENABLED = 'true'
.\scripts\run-netflow-v9.ps1
```

Linux/macOS:

```sh
export CYBNEXIS_NETFLOWV9_ENABLED=true
./scripts/run-netflow-v9.sh
```

Required when enabled:

- `CYBNEXIS_COLLECTOR_ID` and `CYBNEXIS_DEPLOYMENT_ID`
- `CYBNEXIS_CENTRAL_BASE_URL` (must use HTTPS, including loopback)
- `CYBNEXIS_NETFLOWV9_SPOOL_KEY_HEX` (32-byte AES key encoded as 64 hex digits)
- `CYBNEXIS_NETFLOWV9_EXPORTER_ALLOWLIST` (comma-separated source addresses/CIDRs)

Mutual TLS is required for every collector-to-central delivery. Configure
`CYBNEXIS_COLLECTOR_TLS_KEYSTORE`,
`CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD`,
`CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE`, and
`CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD` through approved secure
provisioning. The key store must contain the current collector client identity;
the trust store must contain the approved central server trust anchors. The
shared client validates certificate dates, trusts only the configured server
chain, verifies the server hostname, rejects HTTP URLs, and does not follow
redirects to an insecure endpoint. Missing or invalid TLS material prevents
delivery/startup; there is no loopback HTTP exception or silent fallback.

IPFIX, NetFlow v9, and Syslog use the same delivery client and TLS settings.
The NetFlow v9 launcher checks the required environment variables before
launch; the other entry points must be started with the same environment.
Collector-to-central mTLS authenticates the collector only. It does not
authenticate the upstream UDP exporter and does not enable REAL provenance.

Optional listener settings include `CYBNEXIS_NETFLOWV9_BIND_ADDRESS`
(default `127.0.0.1`), `CYBNEXIS_NETFLOWV9_PORT` (default UDP `2055`),
`CYBNEXIS_NETFLOWV9_MAX_DATAGRAM_SIZE`,
`CYBNEXIS_NETFLOWV9_QUEUE_CAPACITY`, `CYBNEXIS_NETFLOWV9_WORKERS`,
`CYBNEXIS_NETFLOWV9_MAX_TEMPLATES_PER_EXPORTER`,
`CYBNEXIS_NETFLOWV9_TEMPLATE_TTL_MINUTES`,
`CYBNEXIS_NETFLOWV9_SPOOL_DIRECTORY`,
`CYBNEXIS_NETFLOWV9_MAX_SPOOL_BYTES`, and
`CYBNEXIS_NETFLOWV9_HEALTH_PORT` (optional loopback-only health endpoint).
Approve any non-loopback bind and UDP firewall rule before deployment.

Use the service manager's normal stop signal; the JVM shutdown hook closes the
UDP listener and workers. For an attached console, entering `stop` on standard
input requests the same orderly listener closure; a closed/non-interactive
standard input is ignored. A second process may share the encrypted spool
directory only when all processes use the same spool key and byte limit:
spool accounting and mutations use OS file locks, while replay is serialized
separately. Coordination files are excluded from spool byte accounting. Lock
acquisition fails closed after a 10-second total timeout. The
supported guarantee requires a local filesystem with working Java NIO file
locks; NFS/SMB and other distributed filesystems are not qualified.
The first process creates `.cybnexis-spool.policy` with the configured capacity
and a one-way key fingerprint; later processes must match both values or
startup fails closed. This file contains no key material and is excluded from
the configured spool cap.
