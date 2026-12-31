#!/usr/bin/env bash
# log Loki active streams + promtail lag every 30 s
while :; do echo "$(date +%s) $(curl -s -m 20 localhost:13100/metrics | awk '/^loki_ingester_memory_streams\{/{s+=$2} /^loki_discarded_samples_total/{d+=$2} END{print s, d}')"; sleep 30; done
