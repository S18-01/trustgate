#!/usr/bin/env bash
# Live attacks against Kyverno admission on a local kind cluster.
#
# Prerequisites: kind, kubectl, helm, docker, cosign, and at least one release
# of this repo published by the GitHub Actions pipeline (so a signed image exists).
#
#   SIGNED_REF=ghcr.io/s18-01/trustgate@sha256:<digest from the release run> ./attacks/run_cluster_attacks.sh
#
# Writes results/cluster_results.md. Every number in that file comes from this run.
set -uo pipefail

: "${SIGNED_REF:?set SIGNED_REF to a digest reference produced by the release workflow}"
OWNER_IMAGE="ghcr.io/s18-01/trustgate"
UNSIGNED_TAG="${OWNER_IMAGE}:unsigned-test"
RUNS="${RUNS:-10}"
mkdir -p results
OUT=results/cluster_results.md

if ! kind get clusters | grep -q '^trustgate$'; then
  kind create cluster --name trustgate
fi
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
helm upgrade --install kyverno kyverno/kyverno -n kyverno --create-namespace --wait >/dev/null
kubectl apply -f deploy/kyverno/verify-images.yaml >/dev/null
kubectl create namespace attack-test --dry-run=client -o yaml | kubectl apply -f - >/dev/null
sleep 10

try_pod() {  # name image -> prints "admitted" or "denied"
  if kubectl run "$1" -n attack-test --image="$2" --restart=Never >/tmp/tg_out 2>&1; then
    kubectl delete pod "$1" -n attack-test --wait=false >/dev/null 2>&1
    echo admitted
  else
    echo denied
  fi
}

record() {  # id scenario expected actual
  local ok="NO"; [ "$3" = "$4" ] && ok="yes"
  echo "| $1 | $2 | $3 | $4 | $ok |" >> "$OUT"
}

{
  echo "# Cluster attack results ($(date -u +%Y-%m-%dT%H:%MZ))"
  echo
  echo "| ID | Scenario | Expected | Actual | OK |"
  echo "|---|---|---|---|---|"
} > "$OUT"

record C0 "Signed release with trusted provenance" admitted "$(try_pod c0 "$SIGNED_REF")"

# C1: unsigned image pushed to the trusted registry by someone with push access.
docker pull -q python:3.12-slim >/dev/null && docker tag python:3.12-slim "$UNSIGNED_TAG" \
  && docker push -q "$UNSIGNED_TAG" >/dev/null
record C1 "Unsigned image in the trusted registry (stolen push token)" denied "$(try_pod c1 "$UNSIGNED_TAG")"

record C2 "Image from an untrusted registry" denied "$(try_pod c2 docker.io/library/nginx:1.27)"

# C3: image signed by a *different* identity (attacker signs with their own GitHub/OIDC account).
ATTACKER_TAG="${OWNER_IMAGE}:attacker-signed"
docker tag python:3.12-slim "$ATTACKER_TAG" && docker push -q "$ATTACKER_TAG" >/dev/null
echo "C3 needs an interactive OIDC login: run 'cosign sign $ATTACKER_TAG' as yourself, then press enter (or Ctrl-C to skip)"
read -r _ || true
record C3 "Signed, but by an untrusted identity" denied "$(try_pod c3 "$ATTACKER_TAG")"

# C4: Sigstore outage -> policy must fail closed.
sed 's#https://rekor.sigstore.dev#https://rekor.invalid#g' deploy/kyverno/verify-images.yaml | kubectl apply -f - >/dev/null
sleep 5
record C4 "Transparency log unreachable (fail-closed check)" denied "$(try_pod c4 "$SIGNED_REF")"
kubectl apply -f deploy/kyverno/verify-images.yaml >/dev/null
sleep 5

# Admission latency for a verified pod (includes signature + attestation verification).
echo >> "$OUT"
echo "## Admission latency for a verified pod (${RUNS} runs)" >> "$OUT"
for i in $(seq 1 "$RUNS"); do
  s=$(date +%s%N)
  kubectl run "lat-$i" -n attack-test --image="$SIGNED_REF" --restart=Never >/dev/null 2>&1
  e=$(date +%s%N)
  echo $(( (e - s) / 1000000 ))
  kubectl delete pod "lat-$i" -n attack-test --wait=false >/dev/null 2>&1
done | sort -n | awk '{a[NR]=$1} END {printf "\n- p50: %d ms\n- p95: %d ms\n- max: %d ms\n", a[int(NR*0.5+0.5)], a[int(NR*0.95+0.5)], a[NR]}' >> "$OUT"

cat "$OUT"
