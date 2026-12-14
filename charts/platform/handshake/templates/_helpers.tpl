{{- /*
SPDX-FileCopyrightText: 2026 The Officina SDV Authors
SPDX-License-Identifier: Apache-2.0
*/ -}}

{{- define "handshake.labels" -}}
app.kubernetes.io/name: officina-handshake
app.kubernetes.io/part-of: officina-sdv
{{- end -}}

{{- define "handshake.image" -}}
{{- $mirror := .Values.platform.mirror | default (printf "harbor.%s/officina-mirror" .Values.lab.dnsZone) -}}
{{- printf "%s/%s@%s" $mirror .Values.image.path .Values.image.digest -}}
{{- end -}}

{{- /* The jobs need the released image: true once its digest is set. */ -}}
{{- define "handshake.released" -}}
{{- if regexMatch "^sha256:[0-9a-f]{64}$" (.Values.image.digest | default "") }}true{{ end -}}
{{- end -}}

{{- /*
The URL of the S3 store's RGW service: its host and the port the root
application passes (global.objectStore.port, the root chart's one
declaration). No default: without a port the jobs would dial port 80.
*/ -}}
{{- define "handshake.rgwEndpoint" -}}
{{- $port := required "global.objectStore.port is required: the root application passes the S3 store's port" (((.Values.global | default dict).objectStore | default dict).port) | int -}}
{{- printf "http://%s:%d" .Values.storage.rgwHost $port -}}
{{- end -}}

{{- define "handshake.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- /*
handshake.clientJob renders one Job of the client jobs. Arguments (dict):
root, name (Job name suffix), args (the subcommand and its own flags),
hook (PostSync or empty), wave (the hook's sync wave), generate (true for
an on-demand manifest with generateName). Argo CD starts the hooks of one
wave together and the next wave only when all of them have succeeded; a
hook that fails ends the sync, and the later waves do not run until the
sync is retried. Every client job runs as
officina-handshake with a short-lived token, the cluster CA and the lab CA,
and reads the CI identities and the managed secret inventory from its
ConfigMap.
*/ -}}
{{- define "handshake.clientJob" -}}
{{- $r := .root -}}
apiVersion: batch/v1
kind: Job
metadata:
  {{- if .generate }}
  generateName: officina-handshake-{{ .name }}-
  {{- else }}
  name: officina-handshake-{{ .name }}
  {{- end }}
  namespace: officina-handshake
  labels:
    {{- include "handshake.labels" $r | nindent 4 }}
    app.kubernetes.io/component: {{ .name }}
  {{- if .hook }}
  annotations:
    argocd.argoproj.io/hook: {{ .hook }}
    argocd.argoproj.io/sync-wave: {{ required "a hook job needs its sync wave" .wave | quote }}
    argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
  {{- end }}
spec:
  backoffLimit: {{ .backoffLimit | default 6 }}
  ttlSecondsAfterFinished: 86400
  template:
    metadata:
      labels:
        {{- include "handshake.labels" $r | nindent 8 }}
        app.kubernetes.io/component: {{ .name }}
    spec:
      {{- include "handshake.clientPodSpec" (dict "root" $r "name" .name "args" .args "serviceAccount" "officina-handshake") | nindent 6 }}
{{- end -}}

{{- /* The pod spec of a client job or step. */ -}}
{{- define "handshake.clientPodSpec" -}}
{{- $r := .root -}}
restartPolicy: {{ .restartPolicy | default "OnFailure" }}
serviceAccountName: {{ .serviceAccount }}
automountServiceAccountToken: false
securityContext:
  {{- include "handshake.podSecurityContext" $r | nindent 2 }}
containers:
  - name: {{ .name }}
    image: {{ include "handshake.image" $r }}
    args:
      {{- range .args }}
      - {{ . | quote }}
      {{- end }}
      {{- include "handshake.sharedArgs" $r | nindent 6 }}
    securityContext:
      {{- include "handshake.containerSecurityContext" $r | nindent 6 }}
    resources:
      requests: {cpu: 50m, memory: 64Mi}
      limits: {cpu: 500m, memory: 128Mi}
    volumeMounts:
      {{- include "handshake.clientMounts" $r | nindent 6 }}
volumes:
  {{- include "handshake.clientVolumes" $r | nindent 2 }}
{{- end -}}

{{- /* The flags every client job and the rotation step pass. */ -}}
{{- define "handshake.sharedArgs" -}}
- --zone={{ .Values.lab.dnsZone }}
- --openbao-addr={{ .Values.storage.openbaoAddr }}
- --openbao-ca=/var/run/secrets/officina/lab-ca/ca.crt
- --token-file=/var/run/secrets/officina/token
- --cluster-ca=/var/run/secrets/officina/ca.crt
- --rgw-endpoint={{ include "handshake.rgwEndpoint" . }}
- --rgw-credentials=secret:{{ .Values.storage.adminSecret }}
- --collector-url={{ .Values.clients.collectorURL }}
- --audit-endpoint={{ .Values.clients.registryAuditEndpoint }}
- --ci-identities=/etc/officina-handshake/ci-identities.json
- --inventory=/etc/officina-handshake/managed-secrets.yaml
- --max-age-days={{ .Values.secrets.maxAgeDays }}
- --conformance-enabled={{ .Values.conformance.enabled }}
{{- end -}}

{{- define "handshake.clientMounts" -}}
- name: identity
  mountPath: /var/run/secrets/officina
  readOnly: true
- name: lab-ca
  mountPath: /var/run/secrets/officina/lab-ca
  readOnly: true
- name: config
  mountPath: /etc/officina-handshake
  readOnly: true
- name: tmp
  mountPath: /tmp
{{- end -}}

{{- define "handshake.clientVolumes" -}}
# A short-lived token of the service account and the cluster CA, for the
# secret store login and the Kubernetes API.
- name: identity
  projected:
    sources:
      - serviceAccountToken:
          path: token
          expirationSeconds: 3600
      - configMap:
          name: kube-root-ca.crt
          items:
            - key: ca.crt
              path: ca.crt
# The lab CA, which the identity provider's and the registry's
# certificates chain to: ca.crt of a certificate the lab CA issued.
- name: lab-ca
  secret:
    secretName: officina-handshake-lab-ca
    items:
      - key: ca.crt
        path: ca.crt
- name: config
  configMap:
    name: officina-handshake-config
- name: tmp
  emptyDir:
    sizeLimit: 16Mi
{{- end -}}

{{- define "handshake.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}
