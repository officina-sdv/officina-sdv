// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// On an existing cluster the object store runs one OSD on each node's loop
// device: stage 3 passes existingCluster.cephDevices to the root
// application as lab.cephDevices; on servers the list is empty and the
// partition label selects the devices.
func TestStage3PassesTheExistingClustersCephDevices(t *testing.T) {
	cfg := existingClusterConfig(t)
	v, err := stages.Stage3Inputs(cfg, repoLockFile(t), stages.Stage3Files{}, stages.Stage3Options{Signed: true})
	if err != nil {
		t.Fatal(err)
	}
	var want []map[string]string
	for _, d := range cfg.ExistingCluster.CephDevices {
		want = append(want, map[string]string{"node": d.Node, "device": d.Device})
	}
	if len(want) != 3 || !reflect.DeepEqual(v["ceph_devices"], want) {
		t.Errorf("ceph_devices %v, want %v", v["ceph_devices"], want)
	}

	v, err = stages.Stage3Inputs(labConfig(), repoLockFile(t), stages.Stage3Files{}, stages.Stage3Options{Signed: true})
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := v["ceph_devices"].([]map[string]string); !ok || len(d) != 0 {
		t.Errorf("on servers ceph_devices %#v, want an empty list", v["ceph_devices"])
	}

	tf, err := os.ReadFile("../../tofu/stage3-foundation/root-app.tf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tf), "cephDevices = var.ceph_devices") {
		t.Error("root-app.tf does not pass lab.cephDevices to the root application")
	}
	vars, err := os.ReadFile("../../tofu/stage3-foundation/variables.tf")
	if err != nil || !strings.Contains(string(vars), `variable "ceph_devices"`) {
		t.Errorf("variables.tf lacks ceph_devices: %v", err)
	}
}
