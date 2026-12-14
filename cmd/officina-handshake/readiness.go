// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

type readinessFlags struct{ config, apiServer, ca, token, mon, key, workspace, binary string }

func parseReadiness(args []string, stderr io.Writer) (readinessFlags, error) {
	f := readinessFlags{}
	fs := flag.NewFlagSet("ceph-readiness", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.config, "config", "/etc/officina-readiness/config.json", "desired observer policy")
	fs.StringVar(&f.apiServer, "api-server", "https://kubernetes.default.svc", "Kubernetes API")
	fs.StringVar(&f.ca, "ca-file", serviceAccountDir+"/ca.crt", "API CA bundle")
	fs.StringVar(&f.token, "token-file", serviceAccountDir+"/token", "projected service-account token")
	fs.StringVar(&f.mon, "mon-file", "/etc/ceph-mon/data", "projected Rook monitor endpoints")
	fs.StringVar(&f.key, "key-file", "/etc/ceph-client/userKey", "dedicated projected Ceph key")
	fs.StringVar(&f.workspace, "workspace", "/run/ceph-readiness", "private ephemeral configuration directory")
	fs.StringVar(&f.binary, "ceph-binary", "/usr/bin/ceph", "Ceph CLI executable")
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	u, err := url.Parse(f.apiServer)
	if err != nil || u.Scheme != "https" || u.Host == "" || fs.NArg() != 0 || f.config == "" {
		return f, errors.New("invalid readiness arguments")
	}
	return f, nil
}
func runReadiness(ctx context.Context, command string, args []string, stdout, stderr io.Writer) int {
	if command == "install-self" {
		if len(args) != 0 {
			fmt.Fprintln(stderr, "install-self accepts no arguments")
			return 2
		}
		source, err := os.Executable()
		if err == nil {
			err = cephreadiness.InstallBinary(source, "/binary/officina-handshake", 32<<20)
		}
		if err != nil {
			fmt.Fprintln(stderr, "binary installation failed")
			return 1
		}
		return 0
	}
	f, err := parseReadiness(args, stderr)
	if err != nil {
		return 2
	}
	data, err := cephreadiness.ReadFileBounded(f.config, cephreadiness.MaxReceiptBytes)
	if err != nil {
		fmt.Fprintln(stderr, "readiness configuration unavailable")
		return 1
	}
	cfg, err := cephreadiness.DecodeConfig(data)
	if err != nil {
		fmt.Fprintln(stderr, "readiness configuration invalid")
		return 1
	}
	hc, err := httpClient(f.ca)
	if err != nil {
		fmt.Fprintln(stderr, "readiness API trust unavailable")
		return 1
	}
	api := &cephreadiness.HTTPAPI{BaseURL: f.apiServer, Client: hc, TokenFile: f.token}
	if command == "ceph-guard" {
		decision, err := cephreadiness.Guard(ctx, api, cfg, time.Now)
		if err != nil {
			fmt.Fprintln(stderr, "Ceph readiness guard refused progression")
			return 1
		}
		fmt.Fprintln(stdout, "PoC Ceph readiness; warnings: "+strings.Join(decision.Warnings, ", "))
		return 0
	}
	cycle := cephreadiness.Cycle{API: api, Config: cfg, Sample: func(ctx context.Context) (cephreadiness.Sample, error) {
		conf, key, err := cephreadiness.PrepareMounts(f.mon, f.key, f.workspace)
		if err != nil {
			return cephreadiness.Sample{}, err
		}
		return (cephreadiness.CLI{Binary: f.binary, ConfigPath: conf, KeyringPath: key}).Sample(ctx)
	}}
	if err := cephreadiness.RunObserver(ctx, cycle, stdout, nil); err != nil {
		fmt.Fprintln(stderr, "Ceph observer stopped")
		return 1
	}
	return 0
}
