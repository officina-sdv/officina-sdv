{{- /*
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0

officina.namespace renders a namespace with its Pod Security labels and its
NetworkPolicies in one step: default deny for ingress and egress, DNS to
CoreDNS, optionally the Kubernetes API, and the explicit allow rules given.

Arguments (dict):
  root        the chart's top-level context
  name        namespace name
  level       Pod Security level; empty: restricted unless the bootstrap
              exception values list the namespace
  component   value of the officina-sdv.github.io/component label
  apiserver   allow egress to the Kubernetes API (Cilium policy naming the
              kube-apiserver entity)
  ingress     list of {name, pods, ports, fromNamespaces, fromPods, fromCIDRs}
  egress      list of {name, pods, ports, toNamespaces, toPods, toCIDRs}
              (pods/fromPods/toPods are label maps; ports are
              {port, endPort, protocol}; no ports means every port)
  wave        optional sync wave of the namespace inside its Application

officina.s3Port returns the port of the S3 store's Service inside the
cluster, which consumers dial; officina.s3PodPort the port the object
gateway's pods listen on, which network policies open, because they select
pods (argument of both: the chart's top-level context). The root
application passes its one declaration of each as global.objectStore.port
and global.objectStore.gatewayPodPort; no chart has a default, so a chart
rendered without them fails.
*/ -}}
{{- define "officina.s3Port" -}}
{{- required "global.objectStore.port is required: the root application passes the S3 store's port" (((.Values.global | default dict).objectStore | default dict).port) | int -}}
{{- end -}}

{{- define "officina.s3PodPort" -}}
{{- required "global.objectStore.gatewayPodPort is required: the root application passes the object gateway pods' port" (((.Values.global | default dict).objectStore | default dict).gatewayPodPort) | int -}}
{{- end -}}

{{- define "officina.podSecurityLevel" -}}
{{- $level := "restricted" -}}
{{- range ((.root.Values.bootstrapExceptions | default dict).podSecurity | default list) -}}
{{- if eq .namespace $.name }}{{ $level = .level }}{{ end -}}
{{- end -}}
{{- .level | default $level -}}
{{- end -}}

{{- define "officina.peers" -}}
{{- $ns := .namespaces | default list -}}
{{- $pods := .pods -}}
{{- range $ns }}
- namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: {{ . }}
  {{- if $pods }}
  podSelector:
    matchLabels:
      {{- toYaml $pods | nindent 6 }}
  {{- end }}
{{- end }}
{{- if and $pods (not $ns) }}
- podSelector:
    matchLabels:
      {{- toYaml $pods | nindent 6 }}
{{- end }}
{{- range (.cidrs | default list) }}
- ipBlock:
    cidr: {{ . }}
{{- end }}
{{- end -}}

{{- define "officina.ports" -}}
{{- range . }}
- port: {{ .port }}
  {{- with .endPort }}
  endPort: {{ . }}
  {{- end }}
  protocol: {{ .protocol | default "TCP" }}
{{- end }}
{{- end -}}

{{- define "officina.namespace" -}}
{{- $root := .root -}}
{{- $name := .name -}}
{{- $level := include "officina.podSecurityLevel" (dict "root" $root "name" $name "level" .level) -}}
{{- $wave := .wave -}}
apiVersion: v1
kind: Namespace
metadata:
  name: {{ $name }}
  labels:
    pod-security.kubernetes.io/enforce: {{ $level }}
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/audit: {{ $level }}
    pod-security.kubernetes.io/warn: {{ $level }}
    officina-sdv.github.io/component: {{ .component | default $name }}
  {{- if $wave }}
  annotations:
    argocd.argoproj.io/sync-wave: {{ $wave | quote }}
  {{- end }}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: {{ $name }}
  {{- if $wave }}
  annotations:
    argocd.argoproj.io/sync-wave: {{ $wave | quote }}
  {{- end }}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-egress
  namespace: {{ $name }}
  {{- if $wave }}
  annotations:
    argocd.argoproj.io/sync-wave: {{ $wave | quote }}
  {{- end }}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - port: 53
          protocol: UDP
        - port: 53
          protocol: TCP
{{- if .apiserver }}
---
# The Kubernetes API, named by Cilium's kube-apiserver entity: with the
# kube-proxy replacement the Service address is translated before policy, and
# address rules do not select the API server's node addresses.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: allow-apiserver-egress
  namespace: {{ $name }}
  {{- if $wave }}
  annotations:
    argocd.argoproj.io/sync-wave: {{ $wave | quote }}
  {{- end }}
spec:
  endpointSelector: {}
  egress:
    - toEntities:
        - kube-apiserver
      toPorts:
        - ports:
            - port: "6443"
              protocol: TCP
{{- end }}
{{- range (.ingress | default list) }}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ .name }}
  namespace: {{ $name }}
  {{- if $wave }}
  annotations:
    argocd.argoproj.io/sync-wave: {{ $wave | quote }}
  {{- end }}
spec:
  podSelector:
    {{- if .pods }}
    matchLabels:
      {{- toYaml .pods | nindent 6 }}
    {{- else }} {}
    {{- end }}
  policyTypes: [Ingress]
  ingress:
    - from:
        {{- include "officina.peers" (dict "namespaces" .fromNamespaces "pods" .fromPods "cidrs" .fromCIDRs) | indent 8 }}
      {{- if .ports }}
      ports:
        {{- include "officina.ports" .ports | indent 8 }}
      {{- end }}
{{- end }}
{{- range (.egress | default list) }}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ .name }}
  namespace: {{ $name }}
  {{- if $wave }}
  annotations:
    argocd.argoproj.io/sync-wave: {{ $wave | quote }}
  {{- end }}
spec:
  podSelector:
    {{- if .pods }}
    matchLabels:
      {{- toYaml .pods | nindent 6 }}
    {{- else }} {}
    {{- end }}
  policyTypes: [Egress]
  egress:
    - to:
        {{- include "officina.peers" (dict "namespaces" .toNamespaces "pods" .toPods "cidrs" .toCIDRs) | indent 8 }}
      {{- if .ports }}
      ports:
        {{- include "officina.ports" .ports | indent 8 }}
      {{- end }}
{{- end }}
{{- end -}}
