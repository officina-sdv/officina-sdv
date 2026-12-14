// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The deployer image's licence inventory.
const (
	// Inventory lists the third-party software of the deployer image with
	// versions and licences.
	Inventory = "bootloader/licences/inventory.yaml"
	// RuleInventory reports an inventory whose snapshot packages differ from
	// the deployer's package list.
	RuleInventory = "inventory"
)

// InventoryPackage is one distribution package of the inventory.
type InventoryPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Licence string `json:"licence"`
	// Source is where the licence comes from: sbom or debian-copyright.
	Source string `json:"licenceSource,omitempty"`
}

// snapshotPackages reads the inventory's packages installed from the pinned
// snapshot; ok is false when the inventory does not exist.
func snapshotPackages(path string) ([]InventoryPackage, bool, error) {
	var inv struct {
		DistributionPackages struct {
			Snapshot []InventoryPackage `json:"snapshot"`
		} `json:"distributionPackages"`
	}
	if err := readYAML(path, &inv); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("%s: %w", Inventory, err)
	}
	return inv.DistributionPackages.Snapshot, true, nil
}

// CheckInventory compares the inventory's snapshot packages with the
// deployer's package list: every listed package with the same version and a
// licence, and nothing else.
func CheckInventory(root string) ([]Finding, error) {
	listed := map[string]string{}
	if data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(DeployerPackages))); err == nil { //nolint:gosec // inside the checkout
		if listed, err = ParsePackageList(data); err != nil {
			return nil, fmt.Errorf("%s: %w", DeployerPackages, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	snapshot, ok, err := snapshotPackages(filepath.Join(root, filepath.FromSlash(Inventory)))
	if err != nil {
		return nil, err
	}
	if !ok {
		if len(listed) == 0 {
			return nil, nil
		}
		return []Finding{{Rule: RuleInventory, Message: Inventory + " is missing"}}, nil
	}
	inInventory := map[string]InventoryPackage{}
	for _, p := range snapshot {
		inInventory[p.Name] = p
	}
	var out []Finding
	add := func(format string, args ...any) {
		out = append(out, Finding{Rule: RuleInventory, Message: fmt.Sprintf(format, args...)})
	}
	names := make([]string, 0, len(listed))
	for n := range listed {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p, ok := inInventory[n]
		switch {
		case !ok:
			add("%s %s is not in the snapshot list of %s", n, listed[n], Inventory)
		case p.Version != listed[n]:
			add("%s has version %s in %s, the package list has %s", n, p.Version, Inventory, listed[n])
		case unknownLicence(strings.TrimSpace(p.Licence)):
			add("%s has no licence in %s", n, Inventory)
		}
	}
	for _, p := range snapshot {
		if _, ok := listed[p.Name]; !ok {
			add("%s is not on the package list %s but in the snapshot list of %s", p.Name, DeployerPackages, Inventory)
		}
	}
	return out, nil
}
