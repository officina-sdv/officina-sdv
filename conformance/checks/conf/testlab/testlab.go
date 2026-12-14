// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package testlab is the scenario conf.test-lab: it runs the commands of the
// test-lab guide. On servers it downloads and verifies the Ubuntu cloud
// image of a dated release, creates one throwaway VM with the guide's
// commands, checks its partitions, takes and reverts the empty snapshot and
// deletes it; on an existing cluster it creates and deletes a throwaway kind
// cluster. It declares the guide's forms; the run is not implemented yet and
// reports fail.
package testlab

import (
	"context"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
)

// Name is the public name of the scenario.
const Name = "conf.test-lab"

// Check is the registration of conf.test-lab.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// Options of the scenario.
const (
	// OptionImage is the path of the downloaded cloud image.
	OptionImage = "test-lab-image"
	// OptionRelease is the dated release directory of the image.
	OptionRelease = "test-lab-release"
)

// ImageFile is the Ubuntu 24.04 LTS cloud image of the test-lab guide.
const ImageFile = "noble-server-cloudimg-amd64.img"

// The documented command forms of the test-lab guide, as registered.
const (
	FormSums       = "curl -fsSLO https://cloud-images.ubuntu.com/releases/noble/release-<release date>/SHA256SUMS"
	FormImage      = "curl -fsSL -z " + ImageFile + " -o " + ImageFile + " https://cloud-images.ubuntu.com/releases/noble/release-<release date>/" + ImageFile
	FormVerify     = "sha256sum -c --ignore-missing SHA256SUMS"
	FormOSDisk     = "qemu-img create -f qcow2 -F qcow2 -b <images directory>/" + ImageFile + " <vm>-os.qcow2 60G"
	FormDataDisk   = "qemu-img create -f qcow2 <vm>-data.qcow2 80G"
	FormCephDisk   = "qemu-img create -f qcow2 <vm>-ceph.qcow2 120G"
	FormInstall    = "virt-install --import --name <vm> --vcpus 8 --memory 16384 --osinfo ubuntu24.04 --disk path=<vm>-os.qcow2 --disk path=<vm>-data.qcow2 --disk path=<vm>-ceph.qcow2 --network network=default --cloud-init user-data=<vm>-user-data.yaml --noautoconsole"
	FormSnapshot   = "virsh snapshot-create-as <vm> empty"
	FormRevert     = "virsh snapshot-revert <vm> empty"
	FormStart      = "virsh start <vm>"
	FormDestroy    = "virsh destroy <vm>"
	FormUndefine   = "virsh undefine <vm> --remove-all-storage"
	FormKindCreate = "lab-runner kind create --lab <kind lab file>"
	FormKubeconfig = "kind get kubeconfig --name <cluster>"
	FormUnsealKey  = "lab-runner kind unseal-key --lab <kind lab file>"
	FormGitServer  = "lab-runner kind git-server --lab <kind lab file>"
	FormKindDelete = "lab-runner kind delete --lab <kind lab file>"
)

// ServerForms run on a lab of virtual servers, in this order.
var ServerForms = []string{FormSums, FormImage, FormVerify, FormOSDisk, FormDataDisk, FormCephDisk, FormInstall,
	FormSnapshot, FormRevert, FormStart, FormDestroy, FormUndefine}

// KindForms run on an existing-cluster lab, in this order.
var KindForms = []string{FormKindCreate, FormKubeconfig, FormUnsealKey, FormGitServer, FormKindDelete}

// DocsCommands are the documented command forms the scenario runs.
var DocsCommands = append(append([]string{}, ServerForms...), KindForms...)

// Options are the inputs of one run.
type Options struct {
	// Target is servers or kind.
	Target string
	// Image is the path of OptionImage.
	Image string
	// LabFile is the kind lab file of the throwaway cluster.
	LabFile string
	// RunDir is the scenario's working directory.
	RunDir string
	// Path is prepended to PATH for the forms.
	Path  string
	RunID string
	// Plan runs the deployer's plan with a configuration and the recorded
	// lab-profile ConfigMap data, and returns its exit status.
	Plan func(ctx context.Context, config []byte, recorded map[string]string) (int, error)
	// Partitions returns the GPT labels of a VM's disks, read over SSH.
	Partitions func(ctx context.Context, vm string) ([]string, error)
}

// Evaluate runs the scenario. Not implemented yet: it reports fail.
func Evaluate(context.Context, Options) (checks.Report, error) {
	d := map[string]any{}
	(&confkit.Docs{}).Into(d)
	return checks.Report{Verdict: checks.Fail, Details: d, Observations: []string{Name + " is not implemented yet"}}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	return Evaluate(ctx, Options{Target: env.Lab.Target, Image: env.Option(OptionImage), RunID: env.RunID})
}
