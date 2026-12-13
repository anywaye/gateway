{{/*
The name of the chart. Kept as a helper so a generator emits it and so the
release name is the one place a reader looks.
*/}}
{{- define "gateway.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
The release name, which is also the name of every resource this chart
creates: the Argo Application is named `gateway`, so the Helm release is
`gateway`, so the Service is `gateway` and `IDENTITY_URL`'s default
(`http://identity:8080`) resolves the same way for identity's chart.
*/}}
{{- define "gateway.fullname" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
The labels every resource carries. The `app.kubernetes.io` set is the
convention tooling selects on; `app.kubernetes.io/version` moves with
appVersion so a rollout is visible in the same labels that identify it.
*/}}
{{- define "gateway.labels" -}}
app.kubernetes.io/name: {{ include "gateway.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
A host becomes both an Ingress name suffix and a TLS secret name prefix. A
host is a DNS name, so folding every non-alphanumeric run to a dash gives a
stable, valid Kubernetes name without carrying a dot into a resource name.
*/}}
{{- define "gateway.ingressHostLabel" -}}
{{- regexReplaceAll "[^a-z0-9]+" (lower .) "-" | trimAll "-" -}}
{{- end -}}

{{/*
Normalise one ingress.hosts entry to host and secretName. An entry is a host
string or a map with `host` and an optional `tlsSecretName`. An empty host is
refused: it would be a catch-all rule taking traffic meant for other
Ingresses on the same class.
*/}}
{{- define "gateway.ingressHostEntry" -}}
{{- $raw := .entry -}}
{{- $result := dict "host" "" "secretName" "" -}}
{{- if kindIs "string" $raw -}}
{{-   $_ := set $result "host" $raw -}}
{{- else if kindIs "map" $raw -}}
{{-   $_ := set $result "host" (default "" (get $raw "host")) -}}
{{-   $_ := set $result "secretName" (default "" (get $raw "tlsSecretName")) -}}
{{- else -}}
{{-   fail "ingress.hosts entries must be a host string or a map with a host key" -}}
{{- end -}}
{{- if not (get $result "host") -}}
{{-   fail "an ingress.hosts entry has no host" -}}
{{- end -}}
{{- toJson $result -}}
{{- end -}}
