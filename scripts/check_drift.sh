#!/usr/bin/env bash
# Compare what is running in the cluster with digests that passed CI verification.
# Run on a schedule (CronJob or CI cron); a non-zero exit means drift was found.
#
#   VERIFIED=verified-digests.txt ./scripts/check_drift.sh
#
# Collect verified digests from release runs with:
#   gh run download --name verified-digests --dir . <run-id>
set -euo pipefail
: "${VERIFIED:=verified-digests.txt}"
kubectl get pods -A -o json > /tmp/pods.json
trustgate --policy policy.json drift --pods /tmp/pods.json --verified "$VERIFIED"
