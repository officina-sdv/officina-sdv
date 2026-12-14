// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// MonitorConfig accepts the three Rook monitor Service endpoints and selects msgr2 only.
func MonitorConfig(raw string) (string, error) {
	if len(raw) > 4096 {
		return "", errors.New("monitor input exceeds bound")
	}
	parts := strings.Split(strings.TrimSpace(raw), ",")
	if len(parts) != 3 {
		return "", errors.New("expected three monitor endpoints")
	}
	names, addresses := map[string]bool{}, map[string]bool{}
	endpoints := []string{}
	for _, part := range parts {
		name, endpoint, ok := strings.Cut(part, "=")
		if !ok || !storeName.MatchString(name) || names[name] {
			return "", errors.New("invalid monitor name")
		}
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil || port != "6789" && port != "3300" {
			return "", errors.New("unsupported monitor endpoint")
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.Zone() != "" || addresses[ip.String()] {
			return "", errors.New("invalid monitor address")
		}
		names[name] = true
		addresses[ip.String()] = true
		endpoints = append(endpoints, "v2:"+net.JoinHostPort(ip.String(), "3300"))
	}
	sort.Strings(endpoints)
	return "[global]\nmon_host = " + strings.Join(endpoints, ",") + "\nauth_client_required = cephx\nauth_cluster_required = cephx\nauth_service_required = cephx\n", nil
}

// PrepareMounts rereads projected inputs on each cycle and writes private ephemeral files.
// A failure never permits sampling with the previous key/configuration.
func PrepareMounts(monPath, keyPath, workspace string) (string, string, error) {
	mon, err := ReadFileBounded(monPath, 4096)
	if err != nil {
		return "", "", err
	}
	config, err := MonitorConfig(string(mon))
	if err != nil {
		return "", "", err
	}
	key, err := ReadFileBounded(keyPath, 1024)
	if err != nil {
		return "", "", err
	}
	value := strings.TrimSpace(string(key))
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) < 16 || len(decoded) > 128 || strings.ContainsAny(value, "\r\n") {
		return "", "", errors.New("invalid projected Ceph key")
	}
	confPath := filepath.Join(workspace, "ceph.conf")
	privateKeyPath := filepath.Join(workspace, "keyring")
	if err = privateFile(confPath, []byte(config)); err != nil {
		return "", "", err
	}
	if err = privateFile(privateKeyPath, []byte("[client.officina-readiness]\nkey = "+value+"\n")); err != nil {
		return "", "", err
	}
	return confPath, privateKeyPath, nil
}
func privateFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ceph-")
	if err != nil {
		return errors.New("private workspace unavailable")
	}
	name := f.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return errors.New("private workspace write failed")
	}
	if err = f.Close(); err != nil {
		return errors.New("private workspace close failed")
	}
	if err = os.Rename(name, path); err != nil {
		return errors.New("private workspace replacement failed")
	}
	return nil
}

// InstallBinary copies a bounded executable into an empty shared volume without overwriting.
func InstallBinary(source, destination string, limit int64) error {
	if limit <= 0 {
		return errors.New("invalid binary size bound")
	}
	in, err := os.Open(source)
	if err != nil {
		return errors.New("binary source unavailable")
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("binary destination is not empty")
	}
	complete := false
	defer func() {
		_ = out.Close()
		if !complete {
			_ = os.Remove(destination)
		}
	}()
	n, err := io.Copy(out, io.LimitReader(in, limit+1))
	if err != nil || n > limit || n == 0 {
		return errors.New("binary copy exceeds bounds")
	}
	if err = out.Chmod(0555); err != nil {
		return fmt.Errorf("binary permissions could not be set")
	}
	if err = out.Close(); err != nil {
		return errors.New("binary copy close failed")
	}
	complete = true
	return nil
}
