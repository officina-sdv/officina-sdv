// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

// The bill of materials and its inputs.
const (
	// BOMDir is the committed bill of materials.
	BOMDir = "docs/bom"
	// DeployerPackages lists the distribution packages the deployer image
	// installs on top of its base image.
	DeployerPackages = "bootloader/distribution-packages.txt"
	// RuleBOM reports a committed bill of materials that is not the
	// generated one.
	RuleBOM = "bom"
	// distributionClass is the approved class of distribution packages.
	distributionClass = "distribution-packages"
	deployerImage     = "officina-bootloader"
)

const bomHeader = "<!--\nSPDX-FileCopyrightText: 2026 The Officina SDV Authors\nSPDX-License-Identifier: Apache-2.0\n-->\n\n"

// BOMInput is what the bill of materials is generated from.
type BOMInput struct {
	LockPath, ApprovalsPath string
	// Root resolves the SBOM paths of the lock.
	Root string
	// PackageList is the deployer image's package list; left out when the
	// file does not exist.
	PackageList string
	// Inventory gives the licences of the package list's packages.
	Inventory string
}

// BOMInputFor returns the inputs of a repository checkout.
func BOMInputFor(root string) BOMInput {
	return BOMInput{
		LockPath:      filepath.Join(root, filepath.FromSlash(LockFile)),
		ApprovalsPath: filepath.Join(root, filepath.FromSlash(ApprovalsFile)),
		Root:          root,
		PackageList:   filepath.Join(root, filepath.FromSlash(DeployerPackages)),
		Inventory:     filepath.Join(root, filepath.FromSlash(Inventory)),
	}
}

func readYAML(path string, v any) error {
	data, err := os.ReadFile(path) //nolint:gosec // inputs of the bill of materials
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, v)
}

func cell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.ReplaceAll(s, "|", `\|`)
}

var licenceIDRE = regexp.MustCompile(`[A-Za-z0-9.+-]+`)

// coveredByClass reports whether one licence identifier of an expression is
// in the class.
func coveredByClass(expr string, class map[string]bool) bool {
	for _, id := range licenceIDRE.FindAllString(expr, -1) {
		if class[id] {
			return true
		}
	}
	return false
}

// GenerateBOM writes the bill of materials: every locked component with its
// version, digest and licence (and the elected licence of an OR
// expression), the distribution packages of the locked images that the
// approved class covers, the deployer image's own distribution packages, and
// the licence approvals. The output is the same on every run.
func GenerateBOM(in BOMInput) (map[string][]byte, error) {
	var lock Lock
	if err := readYAML(in.LockPath, &lock); err != nil {
		return nil, fmt.Errorf("component lock: %w", err)
	}
	var appr struct {
		Approvals []Approval `json:"approvals"`
	}
	if err := readYAML(in.ApprovalsPath, &appr); err != nil {
		return nil, fmt.Errorf("licence approvals: %w", err)
	}
	if len(lock.Components) == 0 {
		return nil, errors.New("component lock: no components")
	}
	class := map[string]bool{}
	for _, a := range appr.Approvals {
		if a.Class == distributionClass {
			for _, l := range a.Licences {
				class[l] = true
			}
		}
	}

	var b bytes.Buffer
	b.WriteString(bomHeader)
	b.WriteString("# Bill of materials\n\n")
	b.WriteString("Every component of an Officina SDV lab, of the deployer image and of the project's CI and\n" +
		"conformance tools, as pinned in the component lock `charts/officina-sdv/components.lock.yaml`.\n" +
		"This page is generated with `make bom`; do not edit it by hand. The licence approvals are in\n" +
		"[licence-approvals.md](licence-approvals.md).\n\n")
	b.WriteString("## Components\n\n")
	b.WriteString("| Component | Kind | Version | Digest | Licence | Elected licence |\n|---|---|---|---|---|---|\n")
	comps := append([]Component(nil), lock.Components...)
	sort.SliceStable(comps, func(i, j int) bool { return comps[i].Name < comps[j].Name })
	for _, c := range comps {
		elected := ""
		if strings.Contains(c.Licence, " OR ") {
			e, err := ElectLicence(c.Licence)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.Name, err)
			}
			elected = e.Elected
			if elected == "" {
				elected = "(approval required)"
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %s | `%s` | %s | %s |\n", cell(c.Name), c.Kind, cell(c.Version), c.Digest, cell(c.Licence), cell(elected))
	}

	b.WriteString("\n## Distribution packages\n\n")
	b.WriteString("Distribution packages of the images, as listed by each image's SBOM, whose licence the approved\n" +
		"class `" + distributionClass + "` covers.\n\n")
	b.WriteString("| Image | Package | Version | Licence |\n|---|---|---|---|\n")
	for _, c := range comps {
		if c.Kind != "image" || c.SBOM == nil || c.SBOM.Path == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(in.Root, filepath.FromSlash(c.SBOM.Path))) //nolint:gosec // SBOM named by the lock
		if err != nil {
			return nil, fmt.Errorf("%s: SBOM: %w", c.Name, err)
		}
		pkgs, err := ParseSBOM(data)
		if err != nil {
			return nil, fmt.Errorf("%s: SBOM: %w", c.Name, err)
		}
		sort.SliceStable(pkgs, func(i, j int) bool {
			if pkgs[i].Name != pkgs[j].Name {
				return pkgs[i].Name < pkgs[j].Name
			}
			return pkgs[i].Version < pkgs[j].Version
		})
		for _, p := range pkgs {
			if p.IsDistribution() && coveredByClass(p.Licence, class) {
				fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", cell(c.Name), cell(p.Name), cell(p.Version), cell(p.Licence))
			}
		}
	}

	if data, err := os.ReadFile(in.PackageList); err == nil { //nolint:gosec // the deployer's package list
		list, err := ParsePackageList(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", DeployerPackages, err)
		}
		names := make([]string, 0, len(list))
		for n := range list {
			names = append(names, n)
		}
		sort.Strings(names)
		licences := map[string]string{}
		if in.Inventory != "" {
			snapshot, _, err := snapshotPackages(in.Inventory)
			if err != nil {
				return nil, err
			}
			for _, p := range snapshot {
				if p.Version == list[p.Name] {
					licences[p.Name] = p.Licence
				}
			}
		}
		b.WriteString("\n## Deployer image packages\n\n")
		b.WriteString("Distribution packages that the deployer image `" + deployerImage + "` installs on top of its base\n" +
			"image from the pinned distribution snapshot, as listed in `" + DeployerPackages + "`, with\n" +
			"the licences of the image's licence inventory `" + Inventory + "`.\n\n")
		b.WriteString("| Image | Package | Version | Licence |\n|---|---|---|---|\n")
		for _, n := range names {
			lic := licences[n]
			if lic == "" {
				lic = "(not in the licence inventory)"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", deployerImage, cell(n), cell(list[n]), cell(lic))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	var a bytes.Buffer
	a.WriteString(bomHeader)
	a.WriteString("# Licence approvals\n\n")
	a.WriteString("The components and distribution packages under a GPL or AGPL licence that Officina SDV ships,\n" +
		"and the conditions it ships them under, from `licence-approvals.yaml`. This page is generated with\n" +
		"`make bom`; do not edit it by hand.\n\n")
	a.WriteString("## Components\n\n| Component | Licence | Scope | Approved by | Date |\n|---|---|---|---|---|\n")
	var classes []Approval
	for _, ap := range appr.Approvals {
		if ap.Class != "" {
			classes = append(classes, ap)
			continue
		}
		fmt.Fprintf(&a, "| %s | %s | %s | %s | %s |\n", cell(ap.Component), cell(ap.Licence), cell(ap.Scope), cell(ap.Approver), ap.Date)
	}
	for _, ap := range appr.Approvals {
		if ap.Class != "" {
			continue
		}
		fmt.Fprintf(&a, "\n### %s\n\n%s\n\nConditions:\n\n", ap.Component, cell(ap.Rationale))
		for _, c := range ap.Conditions {
			fmt.Fprintf(&a, "- %s\n", cell(c))
		}
	}
	for _, cl := range classes {
		fmt.Fprintf(&a, "\n## Class %s\n\nLicences: %s.\n\nScope: %s.\n\n%s\n\nConditions:\n\n", cl.Class,
			strings.Join(cl.Licences, ", "), cell(cl.Scope), cell(cl.Rationale))
		for _, c := range cl.Conditions {
			fmt.Fprintf(&a, "- %s\n", cell(c))
		}
		fmt.Fprintf(&a, "\nApproved by %s on %s.\n", cell(cl.Approver), cl.Date)
	}
	return map[string][]byte{"README.md": b.Bytes(), "licence-approvals.md": a.Bytes()}, nil
}

// CheckBOM compares the committed bill of materials with the generated one.
func CheckBOM(root string) ([]Finding, error) {
	files, err := GenerateBOM(BOMInputFor(root))
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Finding
	for _, n := range names {
		rel := BOMDir + "/" + n
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // inside the checkout
		switch {
		case errors.Is(err, os.ErrNotExist):
			out = append(out, Finding{Rule: RuleBOM, Message: rel + " is missing; run make bom"})
		case err != nil:
			return nil, err
		case !bytes.Equal(got, files[n]):
			out = append(out, Finding{Rule: RuleBOM, Message: rel + " is not current; run make bom"})
		}
	}
	return out, nil
}
