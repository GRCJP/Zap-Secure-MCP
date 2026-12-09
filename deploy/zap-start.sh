#!/usr/bin/env bash
# Reference ZAP launcher for the STAGING scanner (round 6c, Sentinel N10).
# ZAP's OpenAPI parser (swagger-parser) fetches referenced documents with java.net.URL,
# outside ZAP's HttpSender. These JVM proxy properties send those fetches back into ZAP
# itself, so the zap-mcp request guard sees and blocks anything out of scope. They are
# MANDATORY for the STAGING ZAP: zap-mcp checks them (the guard reports them when it loads)
# and refuses API import for a non-test host without them. Membrane (SOAP/WSDL) ignores
# them: the network egress limit (condition 9) stays required.
#
# The ZAP API key is NOT passed on the command line (visible in the process list); set it
# in ZAP's config.xml in the ZAP home folder from the secrets manager before start.
# Usage: ZAP_HOME=/var/lib/zap ZAP_PORT=8080 ZAP_JAR=/opt/zap/zap-2.17.1.jar ./zap-start.sh
set -euo pipefail
: "${ZAP_JAR:?path to zap-<version>.jar}"
: "${ZAP_HOME:?ZAP home folder (holds config.xml with api.key)}"
PORT=${ZAP_PORT:-8080}
case "$PORT" in ''|*[!0-9]*) echo "ZAP_PORT must be a number" >&2; exit 2 ;; esac
exec java -Xmx"${ZAP_XMX:-2g}" \
  -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort="$PORT" \
  -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort="$PORT" \
  -Dhttp.nonProxyHosts= \
  -jar "$ZAP_JAR" -daemon -host 127.0.0.1 -port "$PORT" -dir "$ZAP_HOME" \
  -config start.checkForUpdates=false -config start.checkAddonUpdates=false
