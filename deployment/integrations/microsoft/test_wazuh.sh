#!/bin/sh
# Uses only the cached official image. All data and processes are disposable.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
image=wazuh/wazuh-manager:4.14.10
docker image inspect "$image" >/dev/null
name=df-ms-rules-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
docker run -d --network none --memory 640m --cpus 1 --pids-limit 180 --pull never \
    --name "$name" --entrypoint /bin/sleep "$image" 180 >/dev/null
trap 'docker rm -fv "$name" >/dev/null' EXIT
docker exec "$name" bash /etc/cont-init.d/0-wazuh-init >/dev/null
docker cp "$here/../wazuh-2.0.2/deceptionfield_rules.xml" "$name:/var/ossec/etc/rules/deceptionfield_rules.xml"
docker cp "$here/microsoft_rules.xml" "$name:/var/ossec/etc/rules/microsoft_rules.xml"
docker exec "$name" /var/ossec/bin/wazuh-analysisd -t
docker exec "$name" /var/ossec/bin/wazuh-analysisd
docker exec "$name" sh -c 'for n in $(seq 1 20); do test ! -S /var/ossec/queue/sockets/logtest || exit 0; sleep 1; done; tail -n 12 /var/ossec/logs/ossec.log; exit 1'
DF_MS_WAZUH_CONTAINER="$name" python3 "$here/test_rules.py"
