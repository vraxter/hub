package main

import (
	"fmt"
	"slices"
	"strings"
)

func auditK8sObject(docName string, obj map[string]any, in AuditInput) []K8sFinding {
	kind, _ := obj["kind"].(string)
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return nil
	}
	meta, _ := obj["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	ns, _ := meta["namespace"].(string)
	if name == "" {
		name = "unnamed"
	}
	resRef := fmt.Sprintf("%s:%s/%s", docName, kind, name)
	if ns != "" {
		resRef = fmt.Sprintf("%s:%s/%s/%s", docName, ns, kind, name)
	}

	var out []K8sFinding
	switch kind {
	case "Pod":
		if spec, ok := obj["spec"].(map[string]any); ok {
			out = append(out, auditPodSpec(resRef, spec, in)...)
		}
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		if spec := digMap(obj, "spec", "template", "spec"); spec != nil {
			out = append(out, auditPodSpec(resRef, spec, in)...)
		}
	case "CronJob":
		if spec := digMap(obj, "spec", "jobTemplate", "spec", "template", "spec"); spec != nil {
			out = append(out, auditPodSpec(resRef, spec, in)...)
		}
	case "Role", "ClusterRole":
		out = append(out, auditRBACRole(resRef, obj)...)
	case "RoleBinding", "ClusterRoleBinding":
		out = append(out, auditRBACBinding(resRef, obj)...)
	case "Service":
		out = append(out, auditService(resRef, obj)...)
	}
	return out
}

func auditPodSpec(resRef string, spec map[string]any, in AuditInput) []K8sFinding {
	var out []K8sFinding
	for _, field := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if boolVal(spec[field]) {
			out = append(out, K8sFinding{
				ControlID:   "K8S-005",
				Severity:    "FAIL",
				Resource:    resRef,
				Message:     fmt.Sprintf("Pod spec enables %s: true, breaking host namespace isolation", field),
				Remediation: fmt.Sprintf("Set spec.%s: false unless explicitly justified by a privileged CNI/node daemon policy.", field),
			})
		}
	}

	podSec, _ := spec["securityContext"].(map[string]any)
	podRunAsNonRoot := boolVal(podSec["runAsNonRoot"])

	for _, listKey := range []string{"initContainers", "containers"} {
		rawList, _ := spec[listKey].([]any)
		for _, item := range rawList {
			c, ok := item.(map[string]any)
			if !ok {
				continue
			}
			cname, _ := c["name"].(string)
			if cname == "" {
				cname = "container"
			}
			out = append(out, auditContainer(resRef, cname, c, podRunAsNonRoot, in)...)
		}
	}
	return out
}

func auditContainer(resRef, cname string, c map[string]any, podRunAsNonRoot bool, in AuditInput) []K8sFinding {
	var out []K8sFinding
	sc, _ := c["securityContext"].(map[string]any)

	if boolVal(sc["privileged"]) {
		out = append(out, K8sFinding{
			ControlID: "K8S-001", Severity: "FAIL", Resource: resRef, Container: cname,
			Message:     "Container runs with securityContext.privileged: true",
			Remediation: "Remove privileged: true and drop all Linux capabilities (capabilities.drop: [ALL]).",
		})
	}

	nonRoot := podRunAsNonRoot || boolVal(sc["runAsNonRoot"])
	if intVal(sc["runAsUser"]) == 0 && hasKey(sc, "runAsUser") {
		nonRoot = false
	}
	if !nonRoot {
		out = append(out, K8sFinding{
			ControlID: "K8S-002", Severity: "FAIL", Resource: resRef, Container: cname,
			Message:     "Container does not enforce runAsNonRoot: true (or runs as UID 0)",
			Remediation: "Set securityContext.runAsNonRoot: true and a non-zero runAsUser (>= 10000).",
		})
	}

	if !hasKey(sc, "allowPrivilegeEscalation") || boolVal(sc["allowPrivilegeEscalation"]) {
		out = append(out, K8sFinding{
			ControlID: "K8S-003", Severity: "FAIL", Resource: resRef, Container: cname,
			Message:     "Container does not set securityContext.allowPrivilegeEscalation: false",
			Remediation: "Explicitly set securityContext.allowPrivilegeEscalation: false.",
		})
	}

	if !boolVal(sc["readOnlyRootFilesystem"]) {
		out = append(out, K8sFinding{
			ControlID: "K8S-004", Severity: "WARN", Resource: resRef, Container: cname,
			Message:     "Container root filesystem is writable (readOnlyRootFilesystem != true)",
			Remediation: "Set securityContext.readOnlyRootFilesystem: true and mount bounded emptyDir volumes for temp writes.",
		})
	}

	img, _ := c["image"].(string)
	out = append(out, auditImageRef(resRef, cname, strings.TrimSpace(img), in)...)

	limits := digMap(c, "resources", "limits")
	if limits == nil || !hasKey(limits, "cpu") || !hasKey(limits, "memory") {
		out = append(out, K8sFinding{
			ControlID: "K8S-007", Severity: "WARN", Resource: resRef, Container: cname,
			Message:     "Container is missing explicit resources.limits.cpu and/or resources.limits.memory",
			Remediation: "Define bounded CPU and memory limits to prevent noisy-neighbor DoS.",
		})
	}
	return out
}

func auditImageRef(resRef, cname, img string, in AuditInput) []K8sFinding {
	var out []K8sFinding
	if img == "" {
		return out
	}
	hasDigest := strings.Contains(img, "@sha256:")
	lastSlash := strings.LastIndex(img, "/")
	tagPart := img[lastSlash+1:]
	isLatestOrUntagged := !hasDigest && (!strings.Contains(tagPart, ":") || strings.HasSuffix(strings.ToLower(tagPart), ":latest"))
	if in.StrictDigests && !hasDigest {
		out = append(out, K8sFinding{
			ControlID: "K8S-006", Severity: "FAIL", Resource: resRef, Container: cname,
			Message:     fmt.Sprintf("Image %q is not pinned by immutable @sha256 digest", img),
			Remediation: "Pin container image to an immutable SHA-256 digest from an approved internal registry.",
		})
	} else if isLatestOrUntagged {
		out = append(out, K8sFinding{
			ControlID: "K8S-006", Severity: "WARN", Resource: resRef, Container: cname,
			Message:     fmt.Sprintf("Image %q uses mutable :latest or omitted tag", img),
			Remediation: "Pin container image to an explicit semantic version tag or @sha256 digest.",
		})
	}
	for _, reg := range in.ForbiddenRegistries {
		if reg != "" && strings.HasPrefix(strings.ToLower(img), strings.ToLower(strings.TrimSpace(reg))) {
			out = append(out, K8sFinding{
				ControlID: "K8S-010", Severity: "FAIL", Resource: resRef, Container: cname,
				Message:     fmt.Sprintf("Image %q references forbidden registry prefix %q", img, reg),
				Remediation: "Mirror and verify the image inside an enterprise-approved container registry.",
			})
		}
	}
	return out
}

func auditRBACRole(resRef string, obj map[string]any) []K8sFinding {
	var out []K8sFinding
	rules, _ := obj["rules"].([]any)
	for _, raw := range rules {
		r, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		verbs := toStringSlice(r["verbs"])
		resources := toStringSlice(r["resources"])
		if slices.Contains(verbs, "*") || slices.Contains(resources, "*") {
			out = append(out, K8sFinding{
				ControlID: "K8S-008", Severity: "FAIL", Resource: resRef,
				Message:     fmt.Sprintf("RBAC rule grants wildcard privileges (verbs=%v, resources=%v)", verbs, resources),
				Remediation: "Replace '*' wildcards with explicit least-privilege verbs and resource names.",
			})
		}
	}
	return out
}

func auditRBACBinding(resRef string, obj map[string]any) []K8sFinding {
	roleRef, _ := obj["roleRef"].(map[string]any)
	name, _ := roleRef["name"].(string)
	if strings.EqualFold(strings.TrimSpace(name), "cluster-admin") {
		return []K8sFinding{{
			ControlID: "K8S-008", Severity: "FAIL", Resource: resRef,
			Message:     "RBAC binding grants built-in superuser role 'cluster-admin'",
			Remediation: "Bind a scoped least-privilege Role/ClusterRole instead of cluster-admin.",
		}}
	}
	return nil
}

func auditService(resRef string, obj map[string]any) []K8sFinding {
	spec, _ := obj["spec"].(map[string]any)
	svcType, _ := spec["type"].(string)
	if svcType == "LoadBalancer" || svcType == "NodePort" {
		return []K8sFinding{{
			ControlID: "K8S-009", Severity: "WARN", Resource: resRef,
			Message:     fmt.Sprintf("Service exposes type %q directly on node/external perimeter", svcType),
			Remediation: "Prefer ClusterIP behind an authenticated ingress/mesh gateway with TLS 1.3 and network policies.",
		}}
	}
	return nil
}

func digMap(root map[string]any, keys ...string) map[string]any {
	cur := root
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func boolVal(v any) bool {
	b, _ := v.(bool)
	return b
}

func intVal(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case float64:
		return int64(n)
	default:
		return -1
	}
}

func hasKey(m map[string]any, k string) bool {
	if m == nil {
		return false
	}
	_, ok := m[k]
	return ok
}

func toStringSlice(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
