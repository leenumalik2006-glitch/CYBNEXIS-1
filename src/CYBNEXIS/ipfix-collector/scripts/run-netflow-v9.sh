#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
JAR_PATH="$SCRIPT_DIR/../target/cybnexis-ipfix-collector-0.1.0-SNAPSHOT-netflow-v9.jar"

if [ "${CYBNEXIS_NETFLOWV9_ENABLED:-}" != "true" ]; then
    echo "Set CYBNEXIS_NETFLOWV9_ENABLED=true before starting this collector." >&2
    exit 2
fi
require_nonempty() {
    if [ -z "$2" ]; then
        echo "Required collector mTLS configuration variable is missing: $1" >&2
        exit 2
    fi
}
require_nonempty CYBNEXIS_CENTRAL_BASE_URL "${CYBNEXIS_CENTRAL_BASE_URL:-}"
require_nonempty CYBNEXIS_COLLECTOR_TLS_KEYSTORE "${CYBNEXIS_COLLECTOR_TLS_KEYSTORE:-}"
require_nonempty CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD "${CYBNEXIS_COLLECTOR_TLS_KEYSTORE_PASSWORD:-}"
require_nonempty CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE "${CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE:-}"
require_nonempty CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD "${CYBNEXIS_COLLECTOR_TLS_TRUSTSTORE_PASSWORD:-}"
case "$CYBNEXIS_CENTRAL_BASE_URL" in
    https://*) ;;
    *)
        echo "CYBNEXIS_CENTRAL_BASE_URL must use HTTPS." >&2
        exit 2
        ;;
esac
if [ ! -f "$JAR_PATH" ]; then
    echo "NetFlow v9 executable artifact not found: $JAR_PATH" >&2
    exit 2
fi

exec java -jar "$JAR_PATH"
