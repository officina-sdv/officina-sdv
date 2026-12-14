// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"k8s.io/client-go/rest"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// RBAC checks a pod proxy request against the name as the URL gives it,
// scheme and port included ("http:openbao-0:8200"). The stage-3 Role that
// lets the deployer group use the pod proxy names exactly the pods the
// deployer's OpenBao client reaches, in that form; with bare pod names it
// matched no request and initialisation got 403.
func TestOpenBaoProxyRoleNamesThePodsAsTheClientReachesThem(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := regexp.MustCompile(`^/api/v1/namespaces/openbao/pods/([^/]+)/proxy/`).FindStringSubmatch(r.URL.Path)
		if m == nil {
			t.Errorf("request %s is not a pod proxy request in openbao", r.URL.Path)
		} else {
			got = append(got, m[1])
		}
		_, _ = w.Write([]byte(`{"initialized":true}`)) //nolint:misspell // OpenBao's field name
	}))
	defer srv.Close()
	for _, pod := range []string{"openbao-0", "openbao-1", "openbao-2"} {
		c, err := stages.OpenBaoPodClient(&rest.Config{Host: srv.URL}, pod)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Initialised(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	tf, err := os.ReadFile("../../tofu/stage3-foundation/openbao.tf")
	if err != nil {
		t.Fatal(err)
	}
	role := regexp.MustCompile(`(?s)resource "kubernetes_role_v1" "openbao_proxy" \{.*?resource_names\s*=\s*\[([^\]]*)\]`).FindStringSubmatch(string(tf))
	if role == nil {
		t.Fatal("no resource_names in the Role openbao_proxy")
	}
	var names []string
	for _, n := range strings.Split(role[1], ",") {
		if n = strings.Trim(strings.TrimSpace(n), `"`); n != "" {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	slices.Sort(got)
	if !slices.Equal(names, got) {
		t.Errorf("the Role names %q, the deployer's client reaches %q", names, got)
	}
}
