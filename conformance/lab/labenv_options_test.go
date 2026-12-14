// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

func TestParseCheckOptions(t *testing.T) {
	got, err := parseCheckOptions([]string{"install-time-limit=30m", "s3-tests-command=/opt/s3-tests/run"})
	if err != nil || got["install-time-limit"] != "30m" || got["s3-tests-command"] != "/opt/s3-tests/run" {
		t.Errorf("options %v, err %v", got, err)
	}
	for _, bad := range []string{"novalue", "=x", "k=", "tests=a_test.go", "expect-red=true"} {
		if _, err := parseCheckOptions([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	h := newHarness(t)
	if code := h.run("run", "--local", "ci.fake", "--option", "bad"); code != 2 {
		t.Errorf("invalid --option: exit %d, want 2", code)
	}
}

func TestSetLabEnv(t *testing.T) {
	env := &checks.Env{Options: map[string]string{}}
	o := &options{lab: "/lab/lab1.yaml", deployerImage: "registry/officina-bootloader@sha256:1"}
	vars := map[string]string{
		"KUBECONFIG": "/run/officina/kubeconfig",
		"OFFICINA_CONFORMANCE_HARBOR_CREDENTIALS": "/run/officina/harbor",
		"OFFICINA_CONFORMANCE_DEPLOYER_STATE":     "/lab/state",
	}
	setLabEnv(env, o, &driver.LabFile{Name: "lab1", DNSZone: "lab1.example.org"}, "abc", func(k string) string { return vars[k] })
	want := map[string]string{
		"lab-file":           "/lab/lab1.yaml",
		"deployer-image":     "registry/officina-bootloader@sha256:1",
		"git-revision":       "abc",
		"harbor-credentials": "/run/officina/harbor",
		"deployer-state":     "/lab/state",
	}
	for k, v := range want {
		if env.Options[k] != v {
			t.Errorf("option %s = %q, want %q", k, env.Options[k], v)
		}
	}
	if _, ok := env.Options["container-engine"]; ok {
		t.Error("an unset option was passed")
	}
	if env.S3.URL != "https://s3.lab1.example.org" || env.Kube.Kubeconfig != "/run/officina/kubeconfig" {
		t.Errorf("endpoints: %+v %+v", env.S3, env.Kube)
	}
	o.s3Endpoint = "https://s3.other"
	setLabEnv(env, o, &driver.LabFile{DNSZone: "lab1.example.org"}, "abc", func(string) string { return "" })
	if env.S3.URL != "https://s3.other" {
		t.Errorf("--s3-endpoint not used: %s", env.S3.URL)
	}
}
