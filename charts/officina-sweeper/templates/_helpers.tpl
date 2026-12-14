{{- /*
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
*/ -}}

{{- define "officina-sweeper.labels" -}}
app.kubernetes.io/name: officina-sweeper
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "officina-sweeper.selector" -}}
app.kubernetes.io/name: officina-sweeper
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "officina-sweeper.image" -}}
{{- $mirror := .Values.platform.mirror | default (printf "harbor.%s/officina-mirror" .Values.lab.dnsZone) -}}
{{- $digest := .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail "image.digest must be a sha256 digest" -}}
{{- end -}}
{{- printf "%s/%s@%s" $mirror .Values.image.path $digest -}}
{{- end -}}
