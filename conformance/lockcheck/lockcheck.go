// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
)

// Rules reported by the lock check.
const (
	RuleSchema                  = "schema"
	RuleApprovalsSchema         = "approvals-schema"
	RuleFloatingTag             = "floating-tag"
	RuleNotByDigest             = "not-by-digest"
	RuleNotInLock               = "not-in-lock"
	RuleNonOSI                  = "non-osi-licence"
	RuleGPLWithoutApproval      = "gpl-without-approval"
	RuleApprovalScope           = "approval-scope"
	RuleSBOMMissing             = "sbom-missing"
	RuleSBOMChecksum            = "sbom-checksum"
	RulePackageListChecksum     = "package-list-checksum"
	RuleDistributionNotApproved = "distribution-package-not-approved"
	RuleDistributionUnpinned    = "distribution-package-unpinned"
	RuleLanguagePackageGPL      = "language-package-gpl"
	RuleImageNotices            = "image-notices-missing"
	RuleImageCopyright          = "image-copyright-missing"
	// RuleConformanceRendered is a rendered chart manifest that references
	// an image of the stage conformance, which only test labs mirror.
	RuleConformanceRendered = "conformance-image-rendered"
)

// Paths of the repository files the lock check reads.
const (
	LockFile      = "charts/officina-sdv/components.lock.yaml"
	ApprovalsFile = "licence-approvals.yaml"
	SBOMDir       = "charts/officina-sdv/sbom"
	// DeployerImage is the lock entry of the deployer image.
	DeployerImage = "officina-bootloader"
	// DistributionClass is the class entry of the licence approvals.
	DistributionClass = "distribution-packages"
	// CIToolScope is the approval scope of a tool that runs only in CI and on
	// workstations. It covers binary and toolchain entries, never an image.
	CIToolScope = "CI tool, not shipped"
)

// LockInput names the files the lock check reads.
type LockInput struct {
	// LockPath is the component lock.
	LockPath string
	// ApprovalsPath is the licence approvals file.
	ApprovalsPath string
	// Root resolves relative paths in the lock, such as package lists.
	Root string
	// SBOMDir replaces the directory charts/officina-sdv/sbom of SBOM paths.
	SBOMDir string
	// Rendered lists rendered manifest files whose image references are checked.
	Rendered []string
	// ImageDir is the extracted file system of the built deployer image; its
	// licence notices and copyright files are checked when set.
	ImageDir string
}

// Finding is one violation of a lock rule.
type Finding struct {
	Component string
	Rule      string
	Message   string
}

func (f Finding) String() string {
	if f.Component == "" {
		return f.Rule + ": " + f.Message
	}
	return f.Rule + ": " + f.Component + ": " + f.Message
}

// LockReport is the result of the lock check.
type LockReport struct {
	Findings []Finding
	// Elected maps a component to its licence with every OR group replaced by
	// the elected alternative. Components with no OR group are absent.
	Elected map[string]string
	// PackageElected maps "<component>/<package>" to the elected licence of an
	// SBOM package whose licence has an OR group.
	PackageElected map[string]string
}

// Election is the evaluation of one SPDX licence expression.
type Election struct {
	// Elected is the expression with every OR group replaced by its elected
	// alternative; empty when an OR group has no OSI, non-GPL alternative.
	Elected string
	// NeedsApproval lists the GPL and AGPL identifiers that need an approval.
	NeedsApproval []string
	// NonOSI lists identifiers that are not OSI-approved.
	NonOSI []string
}

// Component is one entry of the component lock.
type Component struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
	Source  string `json:"source"`
	Digest  string `json:"digest"`
	Chart   *struct {
		Name   string   `json:"name"`
		Images []string `json:"images"`
	} `json:"chart"`
	Licence              string `json:"licence"`
	Stage                string `json:"stage"`
	BootstrapException   bool   `json:"bootstrapException"`
	BuiltFrom            string `json:"builtFrom"`
	BaseImage            string `json:"baseImage"`
	DistributionSnapshot *struct {
		URL         string `json:"url"`
		SecurityURL string `json:"securityUrl"`
		PackageList struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"packageList"`
	} `json:"distributionSnapshot"`
	SBOM *struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"sbom"`
	Notes string `json:"notes"`
}

// Lock is the component lock.
type Lock struct {
	APIVersion string      `json:"apiVersion"`
	Kind       string      `json:"kind"`
	Components []Component `json:"components"`
}

// Approval is one entry of the licence approvals.
type Approval struct {
	Component  string   `json:"component"`
	Licence    string   `json:"licence"`
	Class      string   `json:"class"`
	Licences   []string `json:"licences"`
	Scope      string   `json:"scope"`
	Rationale  string   `json:"rationale"`
	Conditions []string `json:"conditions"`
	Approver   string   `json:"approver"`
	Date       string   `json:"date"`
}

// Package is one package of an image SBOM.
type Package struct {
	Name    string
	Version string
	// Type is the package URL type, for example deb, rpm, apk or pypi.
	Type    string
	Licence string
}

// IsDistribution reports whether the package is a distribution package.
func (p Package) IsDistribution() bool {
	switch p.Type {
	case "deb", "rpm", "apk":
		return true
	}
	return false
}

var (
	digestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	snapshotPattern = regexp.MustCompile(`^https://snapshot\.debian\.org/archive/[a-z0-9-]+/[0-9]{8}T[0-9]{6}Z/?$`)
	// The two pinned sources of the class distribution-packages; the
	// submatch is the snapshot date.
	mainSnapshotPattern     = regexp.MustCompile(`^https://snapshot\.debian\.org/archive/debian/([0-9]{8})T[0-9]{6}Z/?$`)
	securitySnapshotPattern = regexp.MustCompile(`^https://snapshot\.debian\.org/archive/debian-security/([0-9]{8})T[0-9]{6}Z/?$`)
	componentIndex          = regexp.MustCompile(`^/components/([0-9]+)`)
	scopeToken              = regexp.MustCompile(`[a-z0-9][-a-z0-9]*`)
)

type checker struct {
	in       LockInput
	report   *LockReport
	lock     Lock
	byName   map[string]*Component
	approved []Approval
	sboms    map[string][]Package // component name -> packages of a readable SBOM
}

func (c *checker) add(component, rule, format string, args ...any) {
	c.report.Findings = append(c.report.Findings, Finding{Component: component, Rule: rule, Message: fmt.Sprintf(format, args...)})
}

// LockCheck checks a component lock with its approvals, SBOMs, package lists,
// rendered manifests and, optionally, the built deployer image. An error means
// the check could not read its inputs; rule violations are findings.
func LockCheck(in LockInput) (*LockReport, error) {
	c := &checker{
		in:     in,
		report: &LockReport{Elected: map[string]string{}, PackageElected: map[string]string{}},
		byName: map[string]*Component{},
		sboms:  map[string][]Package{},
	}
	if err := c.loadLock(); err != nil {
		return nil, err
	}
	if err := c.loadApprovals(); err != nil {
		return nil, err
	}
	for i := range c.lock.Components {
		comp := &c.lock.Components[i]
		c.checkReference(comp)
		c.checkLicence(comp)
		c.checkChart(comp)
		c.loadSBOM(comp)
	}
	for i := range c.lock.Components {
		comp := &c.lock.Components[i]
		if comp.Kind == "image" {
			c.checkImage(comp)
		}
	}
	for _, p := range in.Rendered {
		if err := c.checkRendered(p); err != nil {
			return nil, err
		}
	}
	if in.ImageDir != "" {
		c.checkImageContent()
	}
	return c.report, nil
}

func (c *checker) loadLock() error {
	data, err := os.ReadFile(c.in.LockPath)
	if err != nil {
		return fmt.Errorf("read component lock: %w", err)
	}
	if err := schemas.ValidateYAML("components-lock", data); err != nil {
		vs := schemas.Violations(err)
		if vs == nil {
			return fmt.Errorf("component lock %s: %w", c.in.LockPath, err)
		}
		// Decode leniently below to name the component of each violation.
		var raw Lock
		_ = yaml.Unmarshal(data, &raw)
		for _, v := range vs {
			name := ""
			if m := componentIndex.FindStringSubmatch(v.Path); m != nil {
				if i, _ := strconv.Atoi(m[1]); i < len(raw.Components) {
					name = raw.Components[i].Name
				}
			}
			c.add(name, RuleSchema, "%s", v.String())
		}
	}
	if err := yaml.Unmarshal(data, &c.lock); err != nil {
		return fmt.Errorf("component lock %s: %w", c.in.LockPath, err)
	}
	for i := range c.lock.Components {
		comp := &c.lock.Components[i]
		if _, dup := c.byName[comp.Name]; dup {
			c.add(comp.Name, RuleSchema, "component listed twice")
		}
		c.byName[comp.Name] = comp
	}
	return nil
}

func (c *checker) loadApprovals() error {
	data, err := os.ReadFile(c.in.ApprovalsPath)
	if errors.Is(err, os.ErrNotExist) {
		c.add("", RuleApprovalsSchema, "%s: missing", filepath.Base(c.in.ApprovalsPath))
		return nil
	}
	if err != nil {
		return fmt.Errorf("read licence approvals: %w", err)
	}
	if err := schemas.ValidateYAML("licence-approvals", data); err != nil {
		vs := schemas.Violations(err)
		if vs == nil {
			c.add("", RuleApprovalsSchema, "%v", err)
		}
		for _, v := range vs {
			c.add("", RuleApprovalsSchema, "%s", v.String())
		}
		// Invalid entries never approve anything.
		return nil
	}
	var doc struct {
		Approvals []Approval `json:"approvals"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("licence approvals: %w", err)
	}
	c.approved = doc.Approvals
	return nil
}

// shipTarget is what an approval's scope must name for a component of a stage.
func shipTarget(stage string) string {
	if stage == "deployer" {
		return DeployerImage + " image"
	}
	return "lab cluster"
}

func (c *checker) componentApproval(name, licence string) (*Approval, bool) {
	for i, a := range c.approved {
		if a.Component == name && sameExpression(a.Licence, licence) {
			return &c.approved[i], true
		}
	}
	return nil, false
}

// scopeCovers reports whether an approval's scope covers where a component
// ships: the target of its stage, or, for a CI tool, the CI-tool scope.
func scopeCovers(scope string, comp *Component) bool {
	if strings.Contains(scope, shipTarget(comp.Stage)) {
		return true
	}
	ciTool := comp.Stage == "deployer" && (comp.Kind == "binary" || comp.Kind == "toolchain")
	return ciTool && strings.Contains(scope, CIToolScope)
}

// packageApproval reports whether a component entry approves an SBOM language
// package, by package name and licence, for an image its scope names.
func (c *checker) packageApproval(p Package, image string) bool {
	for _, a := range c.approved {
		if a.Component != p.Name || !sameExpression(a.Licence, p.Licence) {
			continue
		}
		for _, tok := range scopeToken.FindAllString(a.Scope, -1) {
			if tok == image {
				return true
			}
		}
	}
	return false
}

func (c *checker) classCovers(id string) bool {
	for _, a := range c.approved {
		if a.Class == DistributionClass {
			for _, l := range a.Licences {
				if l == id {
					return true
				}
			}
		}
	}
	return false
}

// imageRepository returns the repository of an image reference and whether
// the reference carries a tag.
func imageRepository(ref string) (repo string, tagged bool) {
	repo, _, _ = strings.Cut(ref, "@")
	slash := strings.LastIndex(repo, "/")
	if colon := strings.LastIndex(repo, ":"); colon > slash {
		return repo[:colon], true
	}
	return repo, false
}

func (c *checker) checkReference(comp *Component) {
	if comp.Kind == "image" {
		if _, tagged := imageRepository(comp.Source); tagged || strings.Contains(comp.Source, "@") {
			c.add(comp.Name, RuleFloatingTag, "source %q names a tag or digest; sources name the repository only", comp.Source)
		}
	}
	switch comp.Kind {
	case "image", "chart", "binary":
		if comp.Digest != "" && !digestPattern.MatchString(comp.Digest) {
			c.add(comp.Name, RuleSchema, "digest %q is not a sha256 digest", comp.Digest)
		}
	}
}

func (c *checker) checkLicence(comp *Component) {
	if comp.Licence == "" {
		return // reported by the schema
	}
	e, err := ElectLicence(comp.Licence)
	if err != nil {
		c.add(comp.Name, RuleNonOSI, "%v", err)
		return
	}
	if len(e.NonOSI) > 0 {
		c.add(comp.Name, RuleNonOSI, "licence %s is not OSI-approved (%s)", comp.Licence, strings.Join(e.NonOSI, ", "))
		return
	}
	if e.Elected != "" && strings.Contains(strings.ToUpper(comp.Licence), " OR ") {
		c.report.Elected[comp.Name] = e.Elected
	}
	if len(e.NeedsApproval) == 0 {
		return
	}
	a, ok := c.componentApproval(comp.Name, comp.Licence)
	if !ok {
		c.add(comp.Name, RuleGPLWithoutApproval, "licence %s needs a component entry in %s", comp.Licence, ApprovalsFile)
		return
	}
	if !scopeCovers(a.Scope, comp) {
		c.add(comp.Name, RuleApprovalScope, "%s entry of stage %s ships in the %s, but the approval's scope is %q", comp.Kind, comp.Stage, shipTarget(comp.Stage), a.Scope)
	}
}

func (c *checker) checkChart(comp *Component) {
	if comp.Chart == nil {
		return
	}
	for _, img := range comp.Chart.Images {
		if dep, ok := c.byName[img]; !ok || dep.Kind != "image" {
			c.add(comp.Name, RuleNotInLock, "chart renders image %s, which is not an image entry of the lock", img)
		}
	}
}

func (c *checker) resolve(p string) string {
	if c.in.SBOMDir != "" && strings.HasPrefix(p, SBOMDir+"/") {
		return filepath.Join(c.in.SBOMDir, path.Base(p))
	}
	return filepath.Join(c.in.Root, filepath.FromSlash(p))
}

func fileSHA256(p string) (string, []byte, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), data, nil
}

func (c *checker) loadSBOM(comp *Component) {
	if comp.Kind != "image" || comp.SBOM == nil {
		return
	}
	sum, data, err := fileSHA256(c.resolve(comp.SBOM.Path))
	if err != nil {
		c.add(comp.Name, RuleSBOMMissing, "SBOM %s: %v", comp.SBOM.Path, errors.Unwrap(err))
		return
	}
	if sum != comp.SBOM.SHA256 {
		c.add(comp.Name, RuleSBOMChecksum, "SBOM %s has SHA-256 %s, the lock records %s", comp.SBOM.Path, sum, comp.SBOM.SHA256)
		return
	}
	pkgs, err := ParseSBOM(data)
	if err != nil {
		c.add(comp.Name, RuleSBOMMissing, "SBOM %s: %v", comp.SBOM.Path, err)
		return
	}
	c.sboms[comp.Name] = pkgs
}

// ParseSBOM reads the packages of an SPDX JSON SBOM.
func ParseSBOM(data []byte) ([]Package, error) {
	var doc struct {
		SPDXVersion string `json:"spdxVersion"`
		Packages    []struct {
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			ExternalRefs     []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("not SPDX JSON: %w", err)
	}
	if !strings.HasPrefix(doc.SPDXVersion, "SPDX-") {
		return nil, fmt.Errorf("not SPDX JSON: no spdxVersion")
	}
	var out []Package
	for _, p := range doc.Packages {
		pkg := Package{Name: p.Name, Version: p.VersionInfo, Licence: p.LicenseConcluded}
		if unknownLicence(pkg.Licence) {
			pkg.Licence = p.LicenseDeclared
		}
		for _, r := range p.ExternalRefs {
			if r.Type == "purl" && strings.HasPrefix(r.Locator, "pkg:") {
				pkg.Type, _, _ = strings.Cut(strings.TrimPrefix(r.Locator, "pkg:"), "/")
				break
			}
		}
		out = append(out, pkg)
	}
	return out, nil
}

func unknownLicence(l string) bool {
	return l == "" || l == "NOASSERTION" || l == "NONE"
}

func (c *checker) checkImage(comp *Component) {
	pkgs, ok := c.sboms[comp.Name]
	project := comp.BuiltFrom != ""
	var base map[string]string // package name -> version in the base image
	if comp.BaseImage != "" {
		b, ok := c.byName[comp.BaseImage]
		if !ok || b.Kind != "image" {
			c.add(comp.Name, RuleNotInLock, "base image %s is not an image entry of the lock", comp.BaseImage)
		} else {
			base = map[string]string{}
			for _, p := range c.sboms[b.Name] {
				base[p.Name] = p.Version
			}
		}
	}
	listed, pinned := c.packageList(comp)
	if !ok {
		return
	}
	for _, p := range pkgs {
		if unknownLicence(p.Licence) {
			continue
		}
		e, err := ElectLicence(p.Licence)
		if err != nil {
			// Unparseable SBOM licence text gives no GPL information.
			continue
		}
		if e.Elected != "" && strings.Contains(strings.ToUpper(p.Licence), " OR ") {
			c.report.PackageElected[comp.Name+"/"+p.Name] = e.Elected
		}
		if len(e.NeedsApproval) == 0 {
			continue
		}
		if !p.IsDistribution() {
			if dep, ok := c.byName[p.Name]; ok {
				if _, ok := c.componentApproval(dep.Name, dep.Licence); ok {
					continue
				}
			}
			// An unmodified upstream image may carry an approved language package.
			if !project && c.packageApproval(p, comp.Name) {
				continue
			}
			c.add(comp.Name, RuleLanguagePackageGPL, "%s package %s %s under %s needs its own component entry", p.Type, p.Name, p.Version, p.Licence)
			continue
		}
		for _, id := range e.NeedsApproval {
			if !c.classCovers(id) {
				c.add(comp.Name, RuleDistributionNotApproved, "distribution package %s %s under %s is not covered by the class entry %s", p.Name, p.Version, id, DistributionClass)
			}
		}
		if !project {
			continue // a distribution package of a locked upstream or base image
		}
		if v, ok := base[p.Name]; ok && v == p.Version {
			continue
		}
		if pinned && listed[p.Name] == p.Version {
			continue
		}
		c.add(comp.Name, RuleDistributionUnpinned, "distribution package %s %s is neither in the base image nor on the package list of a pinned snapshot", p.Name, p.Version)
	}
}

// packageList reads the package list of a project image's pinned snapshot.
// pinned is false when there is no usable pinned snapshot.
func (c *checker) packageList(comp *Component) (map[string]string, bool) {
	ds := comp.DistributionSnapshot
	if ds == nil {
		return nil, false
	}
	pinned := snapshotPattern.MatchString(ds.URL)
	if !pinned {
		c.add(comp.Name, RuleDistributionUnpinned, "snapshot URL %q has no fixed timestamp", ds.URL)
	}
	if ds.SecurityURL != "" {
		// The second pinned source of the class: the security archive,
		// snapshotted on the same date as the main archive.
		main := mainSnapshotPattern.FindStringSubmatch(ds.URL)
		sec := securitySnapshotPattern.FindStringSubmatch(ds.SecurityURL)
		switch {
		case main == nil:
			c.add(comp.Name, RuleDistributionUnpinned, "security snapshot %q needs a pinned snapshot of the Debian main archive, not %q", ds.SecurityURL, ds.URL)
			pinned = false
		case sec == nil:
			c.add(comp.Name, RuleDistributionUnpinned, "security snapshot URL %q is not a snapshot of the Debian security archive with a fixed timestamp", ds.SecurityURL)
			pinned = false
		case main[1] != sec[1]:
			c.add(comp.Name, RuleDistributionUnpinned, "security snapshot of %s and main archive snapshot of %s are of different dates", sec[1], main[1])
			pinned = false
		}
	}
	sum, data, err := fileSHA256(c.resolve(ds.PackageList.Path))
	if err != nil {
		c.add(comp.Name, RulePackageListChecksum, "package list %s: %v", ds.PackageList.Path, errors.Unwrap(err))
		return nil, false
	}
	if sum != ds.PackageList.SHA256 {
		c.add(comp.Name, RulePackageListChecksum, "package list %s has SHA-256 %s, the lock records %s", ds.PackageList.Path, sum, ds.PackageList.SHA256)
		return nil, false
	}
	list, err := ParsePackageList(data)
	if err != nil {
		c.add(comp.Name, RulePackageListChecksum, "package list %s: %v", ds.PackageList.Path, err)
		return nil, false
	}
	return list, pinned
}

// ParsePackageList reads a "name version" list; lines starting with # are comments.
func ParsePackageList(data []byte) (map[string]string, error) {
	out := map[string]string{}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d is not a \"name version\" line", n)
		}
		out[f[0]] = f[1]
	}
	return out, nil
}

// checkRendered checks the image references of a multi-document manifest.
func (c *checker) checkRendered(file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("read rendered manifest: %w", err)
	}
	refs, err := ImageReferences(data)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, ref := range refs {
		c.checkImageRef(filepath.Base(file), ref)
	}
	return nil
}

func (c *checker) checkImageRef(where, ref string) {
	repo, digest, byDigest := strings.Cut(ref, "@")
	if !byDigest || !digestPattern.MatchString(digest) {
		c.add("", RuleNotByDigest, "%s: image %s is not referenced by digest", where, ref)
		return
	}
	repo, _ = imageRepository(repo)
	for _, comp := range c.lock.Components {
		if comp.Kind != "image" || comp.Digest != digest {
			continue
		}
		// A lab mirror reference keeps the upstream path below officina-mirror/.
		if repo == comp.Source || strings.HasSuffix(repo, "/officina-mirror/"+stripRegistry(comp.Source)) {
			if comp.Stage == "conformance" {
				c.add(comp.Name, RuleConformanceRendered, "%s: image %s is a conformance image, mirrored only to test labs; no chart may render it", where, ref)
			}
			return
		}
	}
	c.add("", RuleNotInLock, "%s: image %s is not in the lock", where, ref)
}

func stripRegistry(source string) string {
	if first, rest, ok := strings.Cut(source, "/"); ok && strings.ContainsAny(first, ".:") {
		return rest
	}
	return source
}

// imageRefPattern matches "<registry>/<path>[:tag][@digest]", where the
// registry is a host name with a dot or a port, or localhost.
var imageRefPattern = regexp.MustCompile(`^(?:(?:localhost|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?::[0-9]+)?|[a-zA-Z0-9-]+:[0-9]+)` +
	`(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@[a-z0-9]+:[a-f0-9]+)?$`)

// ImageReferences returns the image references of a YAML stream: the value of
// every "image" key, every container argument or command item that is an
// image reference (as a whole or after "="), and every environment value that
// is an image reference and whose name ends with IMAGE.
func ImageReferences(data []byte) ([]string, error) {
	dec := yamlv3.NewDecoder(bytes.NewReader(data))
	var refs []string
	for {
		var doc any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		collectImages(doc, &refs)
	}
	return refs, nil
}

func collectImages(v any, refs *[]string) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if s, ok := t[k].(string); ok && k == "image" {
				*refs = append(*refs, s)
				continue
			}
			if items, ok := t[k].([]any); ok {
				switch k {
				case "args", "command":
					collectArgImages(items, refs)
				case "env":
					collectEnvImages(items, refs)
				}
			}
			collectImages(t[k], refs)
		}
	case []any:
		for _, e := range t {
			collectImages(e, refs)
		}
	}
}

// collectArgImages adds the argument items that are image references, as a
// whole or after the first "=".
func collectArgImages(items []any, refs *[]string) {
	for _, e := range items {
		s, ok := e.(string)
		if !ok {
			continue
		}
		if _, v, ok := strings.Cut(s, "="); ok {
			s = v
		}
		if imageRefPattern.MatchString(s) {
			*refs = append(*refs, s)
		}
	}
}

// collectEnvImages adds the environment values that are image references and
// whose name ends with IMAGE.
func collectEnvImages(items []any, refs *[]string) {
	for _, e := range items {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		value, _ := m["value"].(string)
		if strings.HasSuffix(name, "IMAGE") && imageRefPattern.MatchString(value) {
			*refs = append(*refs, value)
		}
	}
}

// Files of the built deployer image that carry its licence obligations.
var imageNotices = []string{"NOTICE", "inventory.yaml", "SOURCE-OFFER.md"}

func (c *checker) checkImageContent() {
	for _, f := range imageNotices {
		p := filepath.Join(c.in.ImageDir, "usr/share/officina/licences", f)
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			c.add(DeployerImage, RuleImageNotices, "/usr/share/officina/licences/%s is missing from the image", f)
		}
	}
	if _, ok := c.byName[DeployerImage]; !ok {
		return
	}
	for _, p := range c.sboms[DeployerImage] {
		if !p.IsDistribution() {
			continue
		}
		cp := filepath.Join(c.in.ImageDir, "usr/share/doc", p.Name, "copyright")
		if _, err := os.Stat(cp); err != nil {
			c.add(DeployerImage, RuleImageCopyright, "/usr/share/doc/%s/copyright is missing from the image", p.Name)
		}
	}
}
