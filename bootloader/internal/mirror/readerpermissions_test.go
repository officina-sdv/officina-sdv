// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/imagescan"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/signatures"
)

// grant is one robot permission: kind "system" (namespace "/") or
// "project" (namespace the project name), a resource and an action.
type grant struct{ kind, namespace, resource, action string }

func (g grant) String() string {
	return g.kind + "/" + g.namespace + "/" + g.resource + ":" + g.action
}

// robotCatalogue holds the read permissions Harbor v2.15 lets a robot hold,
// by kind (its robot permission catalogue); a robot asked with any other
// is refused with 400, as Harbor refuses it.
var robotCatalogue = map[string][]string{
	"system": {"scan-all:read", "project:list", "audit-log:list", "catalog:read", "quota:read", "quota:list", "scanner:read", "scanner:list", "label:read", "registry:read", "registry:list"},
	"project": {
		"project:read", "metadata:read", "metadata:list", "repository:read", "repository:list", "repository:pull",
		"artifact:read", "artifact:list", "scan:read", "sbom:read", "tag:list", "accessory:list", //nolint:misspell // Harbor resource name
		"artifact-addition:read", "scanner:read", "label:read", "label:list", "log:list", "quota:read", //nolint:misspell // Harbor resource name
	},
}

// requiredGrant returns the permission Harbor v2.15 checks for a GET of the
// API path (below /api/v2.0/, still escaped): the scan-all schedule needs
// scan-all read (system); in a project, the project itself needs project
// read, its repositories repository list, its artefacts the artefact list
// permission, one artefact the artefact read permission, its vulnerability
// report the artefact-addition read permission and its accessories
// accessory list. A path the table does not know is not
// served: a call the smoke checks add must be added here with Harbor's rule.
func requiredGrant(path string) (grant, bool) {
	seg := strings.Split(path, "/")
	switch {
	case path == "system/scanAll/schedule":
		return grant{"system", "/", "scan-all", "read"}, true
	case len(seg) < 2 || seg[0] != "projects":
		return grant{}, false
	}
	p := seg[1]
	switch {
	case len(seg) == 2:
		return grant{"project", p, "project", "read"}, true
	case len(seg) == 3 && seg[2] == "repositories":
		return grant{"project", p, "repository", "list"}, true
	case len(seg) < 5 || seg[2] != "repositories" || seg[4] != "artifacts": //nolint:misspell // Harbor API path
		return grant{}, false
	case len(seg) == 5:
		return grant{"project", p, "artifact", "list"}, true //nolint:misspell // Harbor resource name
	case len(seg) == 6:
		return grant{"project", p, "artifact", "read"}, true //nolint:misspell // Harbor resource name
	case len(seg) == 8 && seg[6] == "additions" && seg[7] == "vulnerabilities":
		return grant{"project", p, "artifact-addition", "read"}, true //nolint:misspell // Harbor resource name
	case len(seg) == 7 && seg[6] == "accessories":
		return grant{"project", p, "accessory", "list"}, true
	}
	return grant{}, false
}

// permissionHarbor is a Harbor that serves a robot only the calls whose
// permission the robot holds itself. It does not add what a public project
// grants every account: the reader must not depend on a project's
// visibility, and officina-integration is private.
type permissionHarbor struct {
	t      *testing.T
	mu     sync.Mutex
	robots map[string]map[grant]bool // robot name -> grants
	used   map[string]bool           // required grants served
}

const reportMIME = "application/vnd.security.vulnerability.report; version=1.1"

func newPermissionHarbor(t *testing.T) (*permissionHarbor, *httptest.Server) {
	t.Helper()
	h := &permissionHarbor{t: t, robots: map[string]map[grant]bool{}, used: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(srv.Close)
	return h, srv
}

func (h *permissionHarbor) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v2.0/")
	user, pass, _ := r.BasicAuth()
	if user == "deployer" && pass == "configuration-password" {
		h.admin(w, r, path)
		return
	}
	grants, ok := h.robots[user]
	if !ok || pass != "robot-secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	need, known := requiredGrant(path)
	if r.Method != http.MethodGet || !known {
		h.t.Errorf("the reader called %s %s, which the permission table does not know", r.Method, path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !grants[need] {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	h.used[need.String()] = true
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	seg := strings.Split(path, "/")
	switch {
	case path == "system/scanAll/schedule":
		write(map[string]any{"schedule": map[string]string{"type": "Custom", "cron": mirror.ScanAllSchedule}})
	case len(seg) == 2:
		write(map[string]any{"metadata": map[string]string{"auto_scan": "true", "prevent_vul": "true", "severity": "critical"}})
	case len(seg) == 3:
		write([]map[string]string{{"name": "officina-mirror/argoproj/argocd"}})
	case len(seg) == 5:
		write([]map[string]any{{"digest": "sha256:index", "references": []map[string]any{
			{"child_digest": "sha256:amd64", "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
		}}})
	case len(seg) == 6:
		write(map[string]any{"scan_overview": map[string]any{reportMIME: map[string]string{"end_time": "2026-11-25T02:10:00Z"}}})
	case len(seg) == 8:
		write(map[string]any{reportMIME: map[string]any{"vulnerabilities": []any{}}})
	default:
		write([]map[string]string{{"type": "signature.cosign"}})
	}
}

// admin creates robots, refusing a permission outside the catalogue.
func (h *permissionHarbor) admin(w http.ResponseWriter, r *http.Request, path string) {
	if r.Method != http.MethodPost || path != "robots" {
		h.t.Errorf("unexpected admin call %s %s", r.Method, path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var body struct {
		Name        string `json:"name"`
		Level       string `json:"level"`
		Permissions []struct {
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
			Access    []struct {
				Resource string `json:"resource"`
				Action   string `json:"action"`
			} `json:"access"`
		} `json:"permissions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Level != "system" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	grants := map[grant]bool{}
	for _, p := range body.Permissions {
		for _, a := range p.Access {
			if !slices.Contains(robotCatalogue[p.Kind], a.Resource+":"+a.Action) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(w, `{"errors":[{"message":"bad request permission: %s:%s"}]}`, a.Resource, a.Action)
				return
			}
			grants[grant{p.Kind, p.Namespace, a.Resource, a.Action}] = true
		}
	}
	name := "robot$" + body.Name
	h.robots[name] = grants
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"id": len(h.robots), "name": name, "secret": "robot-secret", "expires_at": 1764115200})
}

// The smoke suite's registry account holds every permission that
// smoke.image-scan and smoke.signatures use, itself: each of their calls is
// served by a registry that checks the permission as Harbor does.
func TestReaderHoldsEveryPermissionTheSmokeChecksUse(t *testing.T) {
	h, srv := newPermissionHarbor(t)
	ctx := context.Background()
	admin := mirror.HarborClient{URL: srv.URL, HTTP: srv.Client(), Credentials: func(context.Context) (string, string, error) {
		return "deployer", "configuration-password", nil
	}}
	r, err := admin.CreateReader(ctx, "officina-smoke-run1")
	if err != nil {
		t.Fatalf("the registry refused the reader: %v", err)
	}
	reg := &labkit.Harbor{URL: srv.URL, User: r.Name, Password: r.Secret, HTTP: srv.Client()}
	src := imagescan.HarborSource{H: reg}
	for _, p := range imagescan.Projects {
		if _, err := src.Project(ctx, p); err != nil {
			t.Errorf("smoke.image-scan reads project %s: %v", p, err)
		}
	}
	if _, _, err := src.Schedule(ctx); err != nil {
		t.Errorf("smoke.image-scan reads the scan-all schedule: %v", err)
	}
	arts, err := src.MirroredArtefacts(ctx)
	if err != nil || len(arts) != 1 || arts[0].LastScan.IsZero() {
		t.Errorf("smoke.image-scan reads the mirrored artefacts and their reports: %+v, %v", arts, err)
	}
	sig := &signatures.LabSource{Harbor: reg, Mirror: "harbor.lab.example/officina-mirror"}
	if ok, err := sig.Signed(ctx, "harbor.lab.example/officina-mirror/argoproj/argocd@sha256:amd64"); err != nil || !ok {
		t.Errorf("smoke.signatures reads the accessories: %t, %v", ok, err)
	}
	for _, want := range []string{
		"system///scan-all:read", "project/officina-mirror/project:read", "project/officina-integration/project:read",
		"project/officina-mirror/repository:list", "project/officina-mirror/artifact:list", "project/officina-mirror/artifact:read", //nolint:misspell // Harbor resource name
		"project/officina-mirror/artifact-addition:read", "project/officina-mirror/accessory:list", //nolint:misspell // Harbor resource name
	} {
		if !h.used[want] {
			t.Errorf("no call of the smoke checks was served with %s", want)
		}
	}
}

// The registry above refuses a call whose permission the robot lacks, so a
// permission missing from the reader fails the test.
func TestPermissionHarborRefusesAMissingPermission(t *testing.T) {
	h, srv := newPermissionHarbor(t)
	h.robots["robot$partial"] = map[grant]bool{{"project", "officina-mirror", "artifact", "read"}: true} //nolint:misspell // Harbor resource name
	reg := &labkit.Harbor{URL: srv.URL, User: "robot$partial", Password: "robot-secret", HTTP: srv.Client()}
	var out any
	err := reg.Get(context.Background(), labkit.ArtefactsPath("officina-mirror", "argoproj/argocd", "sha256:amd64")+"/additions/vulnerabilities", &out)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("a vulnerability report without the artefact-addition read permission: %v, want 403", err)
	}
	if err := reg.Get(context.Background(), labkit.ArtefactsPath("officina-mirror", "argoproj/argocd", "sha256:amd64"), &out); err != nil {
		t.Errorf("an artefact with artifact read: %v", err) //nolint:misspell // Harbor resource name
	}
}
