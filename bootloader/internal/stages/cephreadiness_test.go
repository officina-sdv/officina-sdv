// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
	"github.com/officina-sdv/officina-sdv/internal/cephreadiness"
)

func TestReadinessInputsBindDesiredConfig(t *testing.T) {
	cfg := existingClusterConfig(t)
	cfg.PoC.CephAuthWarningReadiness.Enabled = true
	cfg.Conformance.HandshakeImage = testHandshakeImage
	l, err := stages.LabLock(repoLockFile(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	v, err := stages.Stage3Inputs(cfg, l, stages.Stage3Files{}, stages.Stage3Options{Signed: true})
	if err != nil {
		t.Fatal(err)
	}
	r, ok := v["ceph_readiness"].(map[string]any)
	if !ok || r["enabled"] != true {
		t.Fatal("missing explicit readiness inputs")
	}
	var observer cephreadiness.ObserverConfig
	if err := json.Unmarshal([]byte(r["config"].(string)), &observer); err != nil {
		t.Fatal(err)
	}
	if len(observer.Devices) != 3 || observer.Devices[0].Device != cfg.ExistingCluster.CephDevices[0].Device || observer.Policy.GitRevision != cfg.Git.Revision || !strings.HasSuffix(r["producerImage"].(string), "@"+observer.Policy.ProducerDigest) {
		t.Fatal("desired identity not propagated")
	}
	metadata, err := cephreadiness.DesiredMetadata(observer)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r["metadata"], metadata) {
		t.Fatal("trusted desired metadata not propagated")
	}
	ceph, _ := l.Component("ceph")
	if !strings.Contains(observer.CephImage, ":"+ceph.Version+"@"+ceph.Digest) {
		t.Fatal("CephCluster tagged digest identity differs")
	}
	if len(observer.Policy.ExpectedOSDs) != 0 {
		t.Fatal("invented dynamic OSD identities")
	}
	cfg.PoC.CephAuthWarningReadiness.Enabled = false
	v, err = stages.Stage3Inputs(cfg, l, stages.Stage3Files{}, stages.Stage3Options{Signed: true})
	if err != nil {
		t.Fatal(err)
	}
	if v["ceph_readiness"].(map[string]any)["enabled"] != false {
		t.Fatal("default opt-in leaked")
	}
	cfg.PoC.CephAuthWarningReadiness.Enabled = true
	cfg.ExistingCluster = nil
	if _, err = stages.Stage3Inputs(cfg, l, stages.Stage3Files{}, stages.Stage3Options{Signed: true}); err == nil {
		t.Fatal("accepted ordinary cluster")
	}
}
