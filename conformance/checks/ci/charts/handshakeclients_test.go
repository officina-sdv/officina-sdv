// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// handshakeApp returns the rendered values of one Application of the
// handshake chart.
func handshakeApp(t *testing.T, root []map[string]any, name string) (map[string]any, map[string]any) {
	t.Helper()
	app := named(root, "Application", name)
	if app == nil {
		t.Fatalf("no Application %s", name)
	}
	vals, _ := dig(app, "spec", "source", "helm", "valuesObject").(map[string]any)
	return app, vals
}

// renderClients renders the handshake chart as the Application handshake
// does, with a released image.
func renderClients(t *testing.T) ([]map[string]any, map[string]any) {
	t.Helper()
	_, vals := handshakeApp(t, renderRootDocs(t), "handshake")
	img, _ := vals["image"].(map[string]any)
	if img == nil {
		img = map[string]any{}
		vals["image"] = img
	}
	img["digest"] = testDigest
	return renderChartDocs(t, "charts/platform/handshake", "handshake", "officina-handshake", vals), vals
}

func podSpec(t *testing.T, d map[string]any) map[string]any {
	t.Helper()
	switch d["kind"] {
	case "Job":
		s, _ := dig(d, "spec", "template", "spec").(map[string]any)
		return s
	case "CronJob":
		s, _ := dig(d, "spec", "jobTemplate", "spec", "template", "spec").(map[string]any)
		return s
	}
	t.Fatalf("%v is not a Job or CronJob", d["kind"])
	return nil
}

func requireRestricted(t *testing.T, what string, spec map[string]any) {
	t.Helper()
	psc, _ := spec["securityContext"].(map[string]any)
	if psc["runAsNonRoot"] != true || dig(psc, "seccompProfile", "type") != "RuntimeDefault" {
		t.Errorf("%s pod security context %v is not restricted", what, psc)
	}
	cs, _ := spec["containers"].([]any)
	if len(cs) == 0 {
		t.Fatalf("%s has no container", what)
	}
	for _, c := range cs {
		sc, _ := c.(map[string]any)["securityContext"].(map[string]any)
		if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true || !slices.Equal(strs(dig(sc, "capabilities", "drop")), []string{"ALL"}) {
			t.Errorf("%s container security context %v is not restricted", what, sc)
		}
		if img, _ := c.(map[string]any)["image"].(string); !strings.HasSuffix(img, "officina-sdv/officina-handshake@"+testDigest) {
			t.Errorf("%s image %q, want the handshake image by digest", what, img)
		}
	}
}

func args(spec map[string]any) []string {
	cs, _ := spec["containers"].([]any)
	if len(cs) == 0 {
		return nil
	}
	return strs(cs[0].(map[string]any)["args"])
}

// Wave 5: the Application handshake renders the same chart without the
// storage job and is the only Application that receives the first
// administrator's contact.
func TestHandshakeApplicationOfWaveFive(t *testing.T) {
	root := renderRootDocs(t)
	app, vals := handshakeApp(t, root, "handshake")
	if w := dig(app, "metadata", "annotations", "argocd.argoproj.io/sync-wave"); w != "5" {
		t.Errorf("Application handshake wave %v, want 5", w)
	}
	if dig(app, "spec", "source", "path") != "charts/platform/handshake" || dig(app, "spec", "destination", "namespace") != "officina-handshake" {
		t.Errorf("Application handshake source %v destination %v", dig(app, "spec", "source", "path"), dig(app, "spec", "destination", "namespace"))
	}
	comps, _ := vals["components"].(map[string]any)
	if comps["clients"] != true || comps["storage"] == true {
		t.Errorf("Application handshake components %v, want clients only", comps)
	}
	if _, ok := vals["administrator"].(map[string]any); !ok {
		t.Error("Application handshake does not receive administrator")
	}
	if ids, _ := dig(vals, "ci", "identities").([]any); len(ids) == 0 {
		t.Error("Application handshake does not receive ci.identities")
	}
	if dig(vals, "secrets", "maxAgeDays") == nil {
		t.Error("Application handshake does not receive secrets.maxAgeDays")
	}
	for _, d := range docsOfKind(root, "Application") {
		name := dig(d, "metadata", "name")
		v, _ := dig(d, "spec", "source", "helm", "valuesObject").(map[string]any)
		if _, has := v["administrator"]; has && name != "handshake" {
			t.Errorf("Application %v receives administrator", name)
		}
	}
	_, storage := handshakeApp(t, root, "handshake-storage")
	if c, _ := storage["components"].(map[string]any); c["clients"] == true {
		t.Error("handshake-storage renders the client templates")
	}
}

// The client jobs: the wave-5 PostSync jobs, the daily robot rotation and
// the on-demand jobs the deployer and the break-glass sensor start.
func TestHandshakeClientJobs(t *testing.T) {
	docs, _ := renderClients(t)
	if named(docs, "ServiceAccount", "officina-handshake") != nil {
		t.Error("the Application handshake renders the ServiceAccount officina-handshake, which handshake-storage owns")
	}
	if named(docs, "Job", "officina-handshake-storage") != nil {
		t.Error("the Application handshake renders the storage job")
	}
	want := map[string]struct {
		wave string
		arg  string
	}{
		"officina-handshake-sso":                 {"0", "sso"},
		"officina-handshake-harbor":              {"1", "harbor"},
		"officina-handshake-rgw":                 {"3", "rgw"},
		"officina-handshake-rotate-harbor-admin": {"4", "rotate-harbor-admin"},
	}
	for name, w := range want {
		j := named(docs, "Job", name)
		if j == nil {
			t.Errorf("no Job %s", name)
			continue
		}
		ann, _ := dig(j, "metadata", "annotations").(map[string]any)
		if ann["argocd.argoproj.io/hook"] != "PostSync" || ann["argocd.argoproj.io/sync-wave"] != w.wave {
			t.Errorf("Job %s hook %v wave %v, want PostSync wave %s", name, ann["argocd.argoproj.io/hook"], ann["argocd.argoproj.io/sync-wave"], w.wave)
		}
		spec := podSpec(t, j)
		requireRestricted(t, name, spec)
		if a := args(spec); len(a) == 0 || a[0] != w.arg || !slices.Contains(a, "--zone=lab1.example.org") {
			t.Errorf("Job %s args %v", name, a)
		}
		if spec["serviceAccountName"] != "officina-handshake" || spec["automountServiceAccountToken"] != false {
			t.Errorf("Job %s service account %v automount %v", name, spec["serviceAccountName"], spec["automountServiceAccountToken"])
		}
	}
	sso := args(podSpec(t, named(docs, "Job", "officina-handshake-sso")))
	for _, a := range []string{"--admin-email=", "--admin-name=", "--conformance-enabled="} {
		if !slices.ContainsFunc(sso, func(s string) bool { return strings.HasPrefix(s, a) }) {
			t.Errorf("sso job args %v lack %s", sso, a)
		}
	}
	if h := args(podSpec(t, named(docs, "Job", "officina-handshake-harbor"))); !slices.Contains(h, "--ci-identities=/etc/officina-handshake/ci-identities.json") {
		t.Errorf("harbor job args %v lack the CI identities", h)
	}

	cj := named(docs, "CronJob", "officina-handshake-rotate-robots")
	if cj == nil {
		t.Fatal("no CronJob officina-handshake-rotate-robots")
	}
	if dig(cj, "spec", "schedule") == nil || dig(cj, "spec", "concurrencyPolicy") != "Forbid" {
		t.Errorf("CronJob rotate-robots schedule %v concurrency %v", dig(cj, "spec", "schedule"), dig(cj, "spec", "concurrencyPolicy"))
	}
	requireRestricted(t, "rotate-robots", podSpec(t, cj))
	if a := args(podSpec(t, cj)); len(a) == 0 || a[0] != "rotate-robots" {
		t.Errorf("rotate-robots args %v", a)
	}

	// On-demand jobs: Job manifests in a ConfigMap, started by the deployer
	// (break-glass) and by the break-glass sensor (rotations).
	cm := named(docs, "ConfigMap", "officina-handshake-jobs")
	if cm == nil {
		t.Fatal("no ConfigMap officina-handshake-jobs")
	}
	data, _ := cm["data"].(map[string]any)
	for key, first := range map[string][]string{
		"break-glass-issue-harbor.yaml":    {"break-glass-issue", "--account=harbor"},
		"break-glass-issue-keycloak.yaml":  {"break-glass-issue", "--account=keycloak"},
		"rotate-harbor-admin.yaml":         {"rotate-harbor-admin"},
		"rotate-keycloak-break-glass.yaml": {"rotate-keycloak-break-glass"},
	} {
		raw, _ := data[key].(string)
		var j map[string]any
		if err := yaml.Unmarshal([]byte(raw), &j); err != nil || j["kind"] != "Job" {
			t.Errorf("%s is not a Job manifest: %v", key, err)
			continue
		}
		if dig(j, "metadata", "generateName") == nil || dig(j, "metadata", "namespace") != "officina-handshake" {
			t.Errorf("%s metadata %v, want a generateName in officina-handshake", key, j["metadata"])
		}
		spec := podSpec(t, j)
		requireRestricted(t, key, spec)
		a := args(spec)
		for _, f := range first {
			if !slices.Contains(a, f) {
				t.Errorf("%s args %v lack %s", key, a, f)
			}
		}
	}
}

// Each CI identity gets its robot secret as a registry pull Secret in its
// namespace, refreshed hourly from the secret store.
func TestCIRobotSecretsAreDelivered(t *testing.T) {
	docs, vals := renderClients(t)
	ids, _ := dig(vals, "ci", "identities").([]any)
	for _, i := range ids {
		id := i.(map[string]any)
		name, ns := fmt.Sprint(id["name"]), fmt.Sprint(id["namespace"])
		es := named(docs, "ExternalSecret", "harbor-robot-"+name)
		if es == nil {
			t.Errorf("no ExternalSecret harbor-robot-%s", name)
			continue
		}
		if dig(es, "metadata", "namespace") != ns || dig(es, "spec", "refreshInterval") != "1h" {
			t.Errorf("ExternalSecret harbor-robot-%s namespace %v refresh %v", name, dig(es, "metadata", "namespace"), dig(es, "spec", "refreshInterval"))
		}
		if dig(es, "spec", "target", "name") != "harbor-robot-"+name || dig(es, "spec", "target", "template", "type") != "kubernetes.io/dockerconfigjson" {
			t.Errorf("ExternalSecret harbor-robot-%s target %v", name, dig(es, "spec", "target"))
		}
		found := false
		for _, d := range append(anyList(dig(es, "spec", "data")), anyList(dig(es, "spec", "dataFrom"))...) {
			m, _ := d.(map[string]any)
			key := dig(m, "remoteRef", "key")
			if key == nil {
				key = dig(m, "extract", "key")
			}
			if key == "officina/harbor/robots/"+name {
				found = true
			}
		}
		if !found {
			t.Errorf("ExternalSecret harbor-robot-%s does not read officina/harbor/robots/%s", name, name)
		}
	}
}

func anyList(v any) []any { l, _ := v.([]any); return l }

// The secret rotation: a WorkflowTemplate only officina-admin may submit, a
// daily CronWorkflow, the output parameter rotated, and RBAC limited to
// what the rotation touches.
func TestSecretRotationWorkflow(t *testing.T) {
	docs, vals := renderClients(t)
	wt := named(docs, "WorkflowTemplate", "officina-secret-rotation")
	if wt == nil {
		t.Fatal("no WorkflowTemplate officina-secret-rotation")
	}
	if dig(wt, "metadata", "namespace") != "officina-handshake" || dig(wt, "spec", "serviceAccountName") != "officina-secret-rotation" {
		t.Errorf("WorkflowTemplate namespace %v service account %v", dig(wt, "metadata", "namespace"), dig(wt, "spec", "serviceAccountName"))
	}
	params := map[string]any{}
	for _, p := range anyList(dig(wt, "spec", "arguments", "parameters")) {
		m := p.(map[string]any)
		params[fmt.Sprint(m["name"])] = m["value"]
	}
	if params["scope"] != "due" || fmt.Sprint(params["max-age-days"]) != fmt.Sprint(dig(vals, "secrets", "maxAgeDays")) {
		t.Errorf("WorkflowTemplate parameters %v", params)
	}
	var step map[string]any
	for _, tpl := range anyList(dig(wt, "spec", "templates")) {
		if m := tpl.(map[string]any); m["container"] != nil {
			step = m
		}
	}
	if step == nil {
		t.Fatal("no container step")
	}
	c, _ := step["container"].(map[string]any)
	a := strs(c["args"])
	for _, want := range []string{"rotate-secrets", "--scope={{workflow.parameters.scope}}", "--max-age-days={{workflow.parameters.max-age-days}}", "--rotated-file=/tmp/rotated.json"} {
		if !slices.Contains(a, want) {
			t.Errorf("rotation step args %v lack %s", a, want)
		}
	}
	sc, _ := c["securityContext"].(map[string]any)
	if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true {
		t.Errorf("rotation step security context %v", sc)
	}
	out := false
	for _, p := range anyList(dig(step, "outputs", "parameters")) {
		m := p.(map[string]any)
		if m["name"] == "rotated" && dig(m, "valueFrom", "path") == "/tmp/rotated.json" {
			out = true
		}
	}
	if !out {
		t.Errorf("rotation step outputs %v lack rotated from /tmp/rotated.json", step["outputs"])
	}
	if named(docs, "ServiceAccount", "officina-secret-rotation") == nil {
		t.Error("no ServiceAccount officina-secret-rotation")
	}

	cw := named(docs, "CronWorkflow", "officina-secret-rotation")
	if cw == nil {
		t.Fatal("no CronWorkflow officina-secret-rotation")
	}
	sched := dig(cw, "spec", "schedule")
	if sched == nil {
		sched = strings.Join(strs(dig(cw, "spec", "schedules")), ",")
	}
	if sched != "30 3 * * *" || dig(cw, "spec", "concurrencyPolicy") != "Forbid" {
		t.Errorf("CronWorkflow schedule %v concurrency %v", sched, dig(cw, "spec", "concurrencyPolicy"))
	}
	if dig(cw, "spec", "workflowSpec", "workflowTemplateRef", "name") != "officina-secret-rotation" {
		t.Errorf("CronWorkflow does not run the WorkflowTemplate: %v", dig(cw, "spec", "workflowSpec"))
	}
	scope := ""
	for _, p := range anyList(dig(cw, "spec", "workflowSpec", "arguments", "parameters")) {
		if m := p.(map[string]any); m["name"] == "scope" {
			scope = fmt.Sprint(m["value"])
		}
	}
	if scope != "due" {
		t.Errorf("CronWorkflow scope %q, want due", scope)
	}

	// RBAC of the rotation's service account.
	grants := map[string][]string{} // namespace/resource/name -> verbs
	for _, rb := range docsOfKind(docs, "RoleBinding") {
		subj := anyList(rb["subjects"])
		if len(subj) != 1 || dig(subj[0].(map[string]any), "name") != "officina-secret-rotation" {
			continue
		}
		var role map[string]any
		for _, r := range docsOfKind(docs, "Role") {
			if dig(r, "metadata", "name") == dig(rb, "roleRef", "name") && dig(r, "metadata", "namespace") == dig(rb, "metadata", "namespace") {
				role = r
			}
		}
		if role == nil {
			t.Errorf("RoleBinding %v has no Role in its namespace", dig(rb, "metadata", "name"))
			continue
		}
		ns := fmt.Sprint(dig(role, "metadata", "namespace"))
		for _, r := range anyList(role["rules"]) {
			m := r.(map[string]any)
			names := strs(m["resourceNames"])
			if len(names) == 0 {
				names = []string{"*"}
			}
			for _, res := range strs(m["resources"]) {
				for _, n := range names {
					grants[ns+"/"+res+"/"+n] = append(grants[ns+"/"+res+"/"+n], strs(m["verbs"])...)
				}
			}
		}
	}
	for key, verbs := range map[string][]string{
		"officina-audit-collector/deployments/audit-collector": {"get", "patch"},
		"harbor/deployments/officina-harbor-core":              {"get", "patch"},
		"harbor/statefulsets/officina-harbor-database":         {"get", "patch"},
		"argocd/deployments/argocd-server":                     {"get", "patch"},
		"keycloak/statefulsets/keycloak":                       {"get", "patch"},
		"keycloak/secrets/keycloak-db-keycloak-a":              {"get", "update"},
		"keycloak/secrets/keycloak-db-keycloak-b":              {"get", "update"},
		"keycloak/clusters/keycloak-db":                        {"get", "patch"},
	} {
		for _, v := range verbs {
			if !slices.Contains(grants[key], v) {
				t.Errorf("officina-secret-rotation lacks %s on %s (grants %v)", v, key, grants[key])
			}
		}
	}
	// The Argo Workflows server is not deployed and its client secret is not
	// rotated: the rotation may do nothing in argo-workflows.
	for key := range grants {
		if strings.HasPrefix(key, "argo-workflows/") {
			t.Errorf("officina-secret-rotation is granted %v on %s", grants[key], key)
		}
	}
	for key, verbs := range grants {
		if strings.HasSuffix(key, "/*") && slices.ContainsFunc(verbs, func(v string) bool {
			readOnly := v == "get" || v == "list" || v == "watch"
			forceSync := strings.Contains(key, "externalsecrets") && v == "patch"
			return !readOnly && !forceSync
		}) {
			t.Errorf("officina-secret-rotation may %v every %s", verbs, key)
		}
	}

	// Only officina-admin may submit the template through Argo Workflows.
	sub := named(docs, "ServiceAccount", "officina-admin-rotation")
	if sub == nil || !strings.Contains(fmt.Sprint(dig(sub, "metadata", "annotations", "workflows.argoproj.io/rbac-rule")), "'officina-admin' in groups") {
		t.Errorf("no Argo Workflows SSO service account for officina-admin in officina-handshake: %v", sub)
	}
}
