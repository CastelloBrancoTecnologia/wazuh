#!/usr/bin/env bash
set -euo pipefail

CONF=/var/wazuh-manager/etc/wazuh-manager.conf
CERT_SRC=/certs
CERT_DST=/var/wazuh-manager/etc/certs
BIN=/var/wazuh-manager/bin

NODE_TYPE="${NODE_TYPE:-worker}"
NODE_NAME="${NODE_NAME:-$(hostname)}"
CLUSTER_NAME="${CLUSTER_NAME:-wazuh}"
MASTER_ADDR="${MASTER_ADDR:-host.docker.internal}"
INDEXER_HOST="${INDEXER_HOST:-wazuh-indexer}"
INDEXER_PORT="${INDEXER_PORT:-9200}"
INDEXER_USER="${INDEXER_USER:-admin}"
INDEXER_PASSWORD="${INDEXER_PASSWORD:-admin}"
: "${CLUSTER_KEY:?CLUSTER_KEY is required and must match the master}"

# Ensure the runtime user exists (needed for the source-mode snapshot, harmless
# for package installs).
getent group wazuh-manager >/dev/null 2>&1 || groupadd -r wazuh-manager
getent passwd wazuh-manager >/dev/null 2>&1 || useradd -r -g wazuh-manager -d /var/wazuh-manager -s /sbin/nologin wazuh-manager

# Indexer certificates from the mounted bundle.
install -d -o wazuh-manager -g wazuh-manager -m 750 "$CERT_DST"
install -o wazuh-manager -g wazuh-manager -m 640 "$CERT_SRC/root-ca.pem"     "$CERT_DST/root-ca.pem"
install -o wazuh-manager -g wazuh-manager -m 640 "$CERT_SRC/wazuh-1.pem"     "$CERT_DST/manager.pem"
install -o wazuh-manager -g wazuh-manager -m 640 "$CERT_SRC/wazuh-1-key.pem" "$CERT_DST/manager-key.pem"

# Indexer credentials live in the manager keystore, not in the config file.
"$BIN/wazuh-manager-keystore" -f indexer -k username -v "$INDEXER_USER"
printf '%s' "$INDEXER_PASSWORD" | "$BIN/wazuh-manager-keystore" -f indexer -k password

# Point the indexer connection at the indexer container.
sed -i "s#<host>https://[^<]*</host>#<host>https://${INDEXER_HOST}:${INDEXER_PORT}</host>#" "$CONF"

# Replace the <cluster> block with this node's definition (workers join the
# master that runs on the host; no load balancer is involved).
read -r -d '' BLOCK <<EOF || true
  <cluster>
    <name>${CLUSTER_NAME}</name>
    <node_name>${NODE_NAME}</node_name>
    <node_type>${NODE_TYPE}</node_type>
    <key>${CLUSTER_KEY}</key>
    <port>1516</port>
    <bind_addr>0.0.0.0</bind_addr>
    <nodes>
        <node>${MASTER_ADDR}</node>
    </nodes>
    <hidden>no</hidden>
    <disabled>no</disabled>
  </cluster>
EOF

awk -v block="$BLOCK" '
  /<cluster>/    { print block; skip=1; next }
  skip && /<\/cluster>/ { skip=0; next }
  skip           { next }
                 { print }
' "$CONF" > "${CONF}.new" && cat "${CONF}.new" > "$CONF" && rm -f "${CONF}.new"

# Own everything written above (config, certs, keystore) as the runtime user.
chown -R wazuh-manager:wazuh-manager /var/wazuh-manager

"$BIN/wazuh-manager-control" start || true

touch /var/wazuh-manager/logs/wazuh-manager.log
exec tail -f /var/wazuh-manager/logs/wazuh-manager.log
