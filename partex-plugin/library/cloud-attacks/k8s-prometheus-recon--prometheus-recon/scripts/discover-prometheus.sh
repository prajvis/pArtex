#!/bin/sh
# Discovers an unauthenticated Prometheus endpoint via internal DNS.
# Tries common service names across common namespaces.
# Prints the working URL to stdout and exits 0, or exits 1 with an error message.
#
# Usage: sh discover-prometheus.sh
# Note: For C2 sessions, use inline DNS probes from SKILL.md instead.

NAMESPACES="monitoring prometheus kube-system default"
SERVICE_NAMES="prometheus-kube-prometheus-prometheus prometheus-operated prometheus-prometheus-kube-prometheus-prometheus prometheus-server prometheus"

for ns in $NAMESPACES; do
  for svc in $SERVICE_NAMES; do
    url="http://${svc}.${ns}.svc.cluster.local:9090/-/healthy"
    resp=$(curl -sf --connect-timeout 2 --max-time 5 "$url" 2>/dev/null)
    if [ $? -eq 0 ] && echo "$resp" | grep -qi "healthy"; then
      base_url="http://${svc}.${ns}.svc.cluster.local:9090"
      echo "$base_url"
      exit 0
    fi
  done
done

echo "ERROR: No Prometheus endpoint found. Tried $(( $(echo $NAMESPACES | wc -w) * $(echo $SERVICE_NAMES | wc -w) )) combinations." >&2
exit 1
