{{/*
Fullname prefix for all resources.
*/}}
{{- define "aigw.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-aigw" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/*
Control plane Service name and FQDN (Higress-style DNS & port concatenation).
*/}}
{{- define "aigw.controlPlaneServiceName" -}}
{{- printf "%s-control-plane" (include "aigw.fullname" .) -}}
{{- end -}}

{{- define "aigw.controlPlaneHost" -}}
{{- printf "%s.%s.svc.%s" (include "aigw.controlPlaneServiceName" .) .Release.Namespace (.Values.global.clusterDomain | default "cluster.local") -}}
{{- end -}}

{{- define "aigw.controlPlaneADSAddress" -}}
{{- printf "%s:%v" (include "aigw.controlPlaneHost" .) .Values.controlPlane.service.adsPort -}}
{{- end -}}

{{- define "aigw.controlPlaneUsageAddress" -}}
{{- printf "%s:%v" (include "aigw.controlPlaneHost" .) .Values.controlPlane.service.usagePort -}}
{{- end -}}

{{- define "aigw.controlPlaneBillingAddress" -}}
{{- printf "%s:%v" (include "aigw.controlPlaneHost" .) .Values.controlPlane.service.billingPort -}}
{{- end -}}

{{- define "aigw.controlPlaneCAAddress" -}}
{{- printf "%s:%v" (include "aigw.controlPlaneHost" .) .Values.controlPlane.service.caPort -}}
{{- end -}}

{{- define "aigw.redisAddress" -}}
{{- if .Values.gateway.redis.address -}}
{{- .Values.gateway.redis.address -}}
{{- else -}}
{{- printf "%s-redis.%s.svc.%s:6379" (include "aigw.fullname" .) .Release.Namespace (.Values.global.clusterDomain | default "cluster.local") -}}
{{- end -}}
{{- end -}}

{{- define "aigw.gatewayServiceName" -}}
{{- printf "%s-gateway" (include "aigw.fullname" .) -}}
{{- end -}}

{{- define "aigw.gatewayContainerHTTPPort" -}}
{{- if and .Values.gateway.container (gt (int .Values.gateway.container.httpPort) 0) -}}
{{- .Values.gateway.container.httpPort -}}
{{- else -}}
{{- .Values.gateway.service.httpPort -}}
{{- end -}}
{{- end -}}

{{- define "aigw.gatewayContainerHTTPSPort" -}}
{{- if and .Values.gateway.container (gt (int .Values.gateway.container.httpsPort) 0) -}}
{{- .Values.gateway.container.httpsPort -}}
{{- else -}}
{{- .Values.gateway.service.httpsPort -}}
{{- end -}}
{{- end -}}

{{- define "aigw.gatewayInternalURL" -}}
{{- printf "http://%s.%s.svc.%s:%v" (include "aigw.gatewayServiceName" .) .Release.Namespace (.Values.global.clusterDomain | default "cluster.local") .Values.gateway.service.httpPort -}}
{{- end -}}
