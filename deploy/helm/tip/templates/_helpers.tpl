{{- define "tip.env" -}}
- { name: TIP_BASE_URL, value: {{ .Values.baseUrl | quote }} }
- { name: TIP_SECURE_COOKIES, value: {{ ternary "1" "0" .Values.secureCookies | quote }} }
- { name: TIP_OFFLINE, value: {{ ternary "1" "0" .Values.offline | quote }} }
- { name: TIP_DATA_DIR, value: /data }
- { name: TIP_TRUST_PROXY, value: {{ .Values.trustProxy | quote }} }
- { name: TIP_SSO_HEADER, value: {{ .Values.sso.header | quote }} }
- { name: TIP_SSO_TRUSTED_PROXIES, value: {{ .Values.sso.trustedProxies | quote }} }
- { name: TIP_SSO_DEFAULT_ROLE, value: {{ .Values.sso.defaultRole | quote }} }
- { name: TIP_SSO_ADMIN_GROUP, value: {{ .Values.sso.adminGroup | quote }} }
{{- if .Values.redis.enabled }}
- { name: TIP_REDIS_URL, value: "redis://{{ .Release.Name }}-redis:6379/0" }
{{- else if .Values.redis.redisUrl }}
- { name: TIP_REDIS_URL, value: {{ .Values.redis.redisUrl | quote }} }
{{- end }}
{{- range $k := list "TIP_SECRET_KEY" "TIP_DATABASE_URL" "TIP_ADMIN_PASSWORD" "OTX_API_KEY" "ABUSECH_AUTH_KEY" "NVD_API_KEY" "TIP_METRICS_TOKEN" }}
- name: {{ $k }}
  valueFrom: { secretKeyRef: { name: {{ $.Values.existingSecret }}, key: {{ $k }}, optional: {{ if has $k (list "TIP_SECRET_KEY" "TIP_DATABASE_URL") }}false{{ else }}true{{ end }} } }
{{- end }}
{{- end }}
{{- define "tip.security" -}}
securityContext: { runAsNonRoot: true, runAsUser: 10001, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
{{- end }}
