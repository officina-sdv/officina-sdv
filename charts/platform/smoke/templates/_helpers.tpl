{{- /*
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
*/ -}}

{{- define "smoke.mirror" -}}
{{- if .Values.platform.mirror -}}
{{- .Values.platform.mirror | trimSuffix "/" -}}
{{- else -}}
{{- required "lab.dnsZone is required" .Values.lab.dnsZone | printf "harbor.%s/officina-mirror" -}}
{{- end -}}
{{- end -}}

{{- define "smoke.probeImage" -}}
{{- printf "%s/%s@%s" (include "smoke.mirror" .) .Values.images.probe.path (required "images.probe.digest is required" .Values.images.probe.digest) -}}
{{- end -}}

{{- define "smoke.labels" -}}
app.kubernetes.io/part-of: officina-smoke
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "smoke.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "smoke.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- define "smoke.resources" -}}
requests:
  cpu: 10m
  memory: 16Mi
limits:
  cpu: 100m
  memory: 64Mi
{{- end -}}
