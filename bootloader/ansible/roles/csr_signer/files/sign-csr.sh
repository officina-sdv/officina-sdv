#!/bin/bash
# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Signs a client CSR, read on standard input, with the cluster's client CA and
# prints the client certificate followed by the cluster CA. Only CSRs for the
# groups officina:deployer and officina:conformance are signed, for at most one
# hour. The signing happens on this server through the Kubernetes CSR API, so
# the CA key never leaves it.
#
# Usage: officina-sign-csr --valid-seconds <600-3600> < request.csr
set -euo pipefail

valid=3600
while [ $# -gt 0 ]; do
  case "$1" in
    --valid-seconds) valid="${2:-}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if ! [[ "$valid" =~ ^[0-9]+$ ]] || [ "$valid" -lt 600 ] || [ "$valid" -gt 3600 ]; then
  echo "--valid-seconds must be between 600 and 3600" >&2
  exit 2
fi

kubectl=(/var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml)
cluster_ca=/var/lib/rancher/rke2/server/tls/server-ca.crt

csr="$(head -c 16384)"
if ! printf '%s\n' "$csr" | openssl req -noout -verify >/dev/null 2>&1; then
  echo "no valid CSR on standard input" >&2
  exit 1
fi
subject="$(printf '%s\n' "$csr" | openssl req -noout -subject -nameopt RFC2253)"
subject="${subject#subject=}"

cn="" org="" orgs=0
IFS=',' read -r -a parts <<< "$subject"
for part in "${parts[@]}"; do
  case "$part" in
    CN=*) cn="${part#CN=}" ;;
    O=*) org="${part#O=}"; orgs=$((orgs + 1)) ;;
    *) echo "refused: unexpected subject attribute ${part%%=*}" >&2; exit 1 ;;
  esac
done
allowed=false
if [ "$orgs" -eq 1 ]; then
  if [ "$org" = "officina:deployer" ] && [[ "$cn" == officina-bootloader:* ]]; then allowed=true; fi
  if [ "$org" = "officina:conformance" ] && [[ "$cn" == officina-conformance:* ]]; then allowed=true; fi
fi
if [ "$allowed" != true ]; then
  echo "refused: only officina:deployer and officina:conformance client certificates are signed" >&2
  exit 1
fi

run="${cn#*:}"
if ! [[ "$run" =~ ^[0-9A-Za-z]{1,40}$ ]]; then
  echo "refused: invalid run identifier in the common name" >&2
  exit 1
fi
name="officina-$(printf '%s' "${org#officina:}-$run" | tr 'A-Z' 'a-z')"
request="$(printf '%s\n' "$csr" | base64 -w0)"

cleanup() { "${kubectl[@]}" delete certificatesigningrequest "$name" --ignore-not-found >/dev/null 2>&1 || true; }
trap cleanup EXIT

"${kubectl[@]}" create -f - >/dev/null <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: $name
spec:
  request: $request
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: $valid
  usages:
    - client auth
EOF
"${kubectl[@]}" certificate approve "$name" >/dev/null

cert=""
for _ in $(seq 1 60); do
  cert="$("${kubectl[@]}" get certificatesigningrequest "$name" -o 'jsonpath={.status.certificate}')"
  [ -n "$cert" ] && break
  sleep 1
done
if [ -z "$cert" ]; then
  echo "the certificate was not issued in time" >&2
  exit 1
fi
printf '%s' "$cert" | base64 -d
cat "$cluster_ca"
