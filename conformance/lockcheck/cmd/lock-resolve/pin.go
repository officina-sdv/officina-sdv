// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	digestRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	snapshotRe = regexp.MustCompile(`^https://snapshot\.debian\.org/archive/[a-z0-9-]+/[0-9]{8}T[0-9]{6}Z/?$`)
	// The pinned main and security archive snapshots; the submatch is the date.
	mainSnapshotRe     = regexp.MustCompile(`^https://snapshot\.debian\.org/archive/debian/([0-9]{8})T[0-9]{6}Z/?$`)
	securitySnapshotRe = regexp.MustCompile(`^https://snapshot\.debian\.org/archive/debian-security/([0-9]{8})T[0-9]{6}Z/?$`)
	packageRe          = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+ [A-Za-z0-9.+~:-]+$`)
)

type pinFlags struct {
	image, digest, builtFrom, baseImage string
	sbom, attestation                   string
	snapshot, securitySnapshot          string
	packageList                         string
	version, source, licence, stage     string
}

func cmdPin(args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	var c common
	var p pinFlags
	fs := newFlagSet("pin", stderr, &c)
	fs.StringVar(&p.image, "image", "", "lock entry name of the project image")
	fs.StringVar(&p.digest, "digest", "", "released image digest (sha256:...)")
	fs.StringVar(&p.builtFrom, "built-from", "", "commit the image was built from (40 hex characters)")
	fs.StringVar(&p.baseImage, "base-image", "", "lock entry name of the image it is built on")
	fs.StringVar(&p.sbom, "sbom", "", "SPDX JSON SBOM attached to the release")
	fs.StringVar(&p.attestation, "sbom-attestation", "", "verified SBOM attestation (DSSE envelopes, as printed by cosign verify-attestation)")
	fs.StringVar(&p.snapshot, "distribution-snapshot", "", "pinned distribution snapshot URL (fixed timestamp)")
	fs.StringVar(&p.securitySnapshot, "security-snapshot", "", "pinned Debian security archive snapshot URL of the same date as --distribution-snapshot")
	fs.StringVar(&p.packageList, "package-list", "", "package list installed from the snapshot, relative to the repository root")
	fs.StringVar(&p.version, "version", "", "version, when the entry is created")
	fs.StringVar(&p.source, "source", "", "repository without tag, when the entry is created")
	fs.StringVar(&p.licence, "licence", "", "SPDX licence expression, when the entry is created")
	fs.StringVar(&p.stage, "stage", "", "stage, when the entry is created")
	if err := fs.Parse(args); err != nil {
		return usagef("%v", err)
	}
	if err := refuseCI(getenv); err != nil {
		return err
	}
	switch {
	case p.image == "":
		return usagef("--image is required")
	case !digestRe.MatchString(p.digest):
		return usagef("--digest %q is not a sha256 digest", p.digest)
	case !commitRe.MatchString(p.builtFrom):
		return usagef("--built-from %q is not a full commit SHA (40 hex characters)", p.builtFrom)
	case p.baseImage == "":
		return usagef("--base-image is required")
	case (p.sbom == "") == (p.attestation == ""):
		return usagef("exactly one of --sbom and --sbom-attestation is required")
	case (p.snapshot == "") != (p.packageList == ""):
		return usagef("--distribution-snapshot and --package-list go together")
	}
	if p.snapshot != "" && !snapshotRe.MatchString(p.snapshot) {
		return fmt.Errorf("--distribution-snapshot %q is not a snapshot archive URL with a fixed timestamp", p.snapshot)
	}
	if p.securitySnapshot != "" {
		main := mainSnapshotRe.FindStringSubmatch(p.snapshot)
		sec := securitySnapshotRe.FindStringSubmatch(p.securitySnapshot)
		switch {
		case main == nil:
			return usagef("--security-snapshot needs --distribution-snapshot with a pinned snapshot of the Debian main archive")
		case sec == nil:
			return fmt.Errorf("--security-snapshot %q is not a snapshot of the Debian security archive with a fixed timestamp", p.securitySnapshot)
		case main[1] != sec[1]:
			return fmt.Errorf("--security-snapshot is of %s, --distribution-snapshot of %s: they must be of the same date", sec[1], main[1])
		}
	}
	if err := isAncestor(c.repo, p.builtFrom); err != nil {
		return err
	}

	l, err := loadLock(c.path(c.lock))
	if err != nil {
		return err
	}
	_, base, err := l.find(p.baseImage)
	if err != nil {
		return err
	}
	if base == nil || base.Kind != "image" || base.Name == p.image {
		return fmt.Errorf("--base-image %q does not name a locked image", p.baseImage)
	}

	sbom, err := readReleaseSBOM(p)
	if err != nil {
		return err
	}

	var listSHA string
	if p.packageList != "" {
		if filepath.IsAbs(p.packageList) || strings.HasPrefix(path.Clean(filepath.ToSlash(p.packageList)), "..") {
			return fmt.Errorf("--package-list must be a path inside the repository")
		}
		data, err := os.ReadFile(c.path(p.packageList))
		if err != nil {
			return err
		}
		if err := checkPackageList(data); err != nil {
			return fmt.Errorf("%s: %w", p.packageList, err)
		}
		listSHA = sha256Hex(data)
	}

	node, _, err := l.find(p.image)
	if err != nil {
		return err
	}
	if node == nil {
		if p.version == "" || p.source == "" || p.licence == "" || p.stage == "" {
			return usagef("no lock entry %q: --version, --source, --licence and --stage are required to create it", p.image)
		}
		node = l.appendEntry([][2]string{
			{"name", p.image}, {"kind", "image"}, {"version", p.version},
			{"source", p.source}, {"licence", p.licence}, {"stage", p.stage},
		})
	} else {
		for k, v := range map[string]string{"version": p.version, "source": p.source, "licence": p.licence, "stage": p.stage} {
			if v != "" {
				mapSet(node, k, v)
			}
		}
	}

	rel := path.Join(sbomDir, p.image+".spdx.json")
	mapSet(node, "digest", p.digest)
	mapSet(node, "builtFrom", p.builtFrom)
	mapSet(node, "baseImage", p.baseImage)
	sb := mapChild(node, "sbom")
	mapSet(sb, "path", rel)
	mapSet(sb, "sha256", sha256Hex(sbom))
	if p.snapshot != "" {
		ds := mapChild(node, "distributionSnapshot")
		mapSet(ds, "url", p.snapshot)
		if p.securitySnapshot != "" {
			mapSet(ds, "securityUrl", p.securitySnapshot)
		}
		pl := mapChild(ds, "packageList")
		mapSet(pl, "path", filepath.ToSlash(p.packageList))
		mapSet(pl, "sha256", listSHA)
	}

	// Validate before writing anything.
	data, err := l.encode()
	if err != nil {
		return err
	}
	if err := validateLock(data); err != nil {
		return err
	}
	if err := writeFileAtomic(c.path(rel), sbom); err != nil {
		return err
	}
	if err := writeFileAtomic(l.path, data); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%s: pinned %s built from %s\n", p.image, p.digest, p.builtFrom)
	return nil
}

func isAncestor(repo, commit string) error {
	cmd := exec.Command("git", "merge-base", "--is-ancestor", commit, "HEAD")
	cmd.Dir = repo
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 {
			return fmt.Errorf("--built-from %s is not an ancestor of HEAD", commit)
		}
		return fmt.Errorf("--built-from %s is not a commit of this repository: %s", commit, strings.TrimSpace(string(out)))
	}
	return nil
}

func checkPackageList(data []byte) error {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !packageRe.MatchString(line) {
			return fmt.Errorf("line %d is not a 'name version' entry: %q", n, line)
		}
	}
	return sc.Err()
}

// readReleaseSBOM returns the SBOM of the released image, after checking that
// its subject is the pinned digest.
func readReleaseSBOM(p pinFlags) ([]byte, error) {
	if p.attestation != "" {
		return sbomFromAttestation(p.attestation, p.digest)
	}
	data, err := os.ReadFile(p.sbom)
	if err != nil {
		return nil, err
	}
	subjects, err := sbomSubjects(data)
	if err != nil {
		return nil, err
	}
	if len(subjects) == 0 {
		return nil, fmt.Errorf("SBOM %s names no subject digest", p.sbom)
	}
	for _, s := range subjects {
		if s == p.digest {
			return data, nil
		}
	}
	return nil, fmt.Errorf("SBOM subject %s differs from --digest %s", strings.Join(subjects, ", "), p.digest)
}

// sbomSubjects returns the image digests an SPDX document describes: the
// package URL versions of the described packages, and a digest in the
// document name.
func sbomSubjects(data []byte) ([]string, error) {
	var doc struct {
		Name              string   `json:"name"`
		DocumentDescribes []string `json:"documentDescribes"`
		Packages          []struct {
			SPDXID       string `json:"SPDXID"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			Element string `json:"spdxElementId"`
			Type    string `json:"relationshipType"`
			Related string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("SBOM is not SPDX JSON: %w", err)
	}
	described := map[string]bool{}
	for _, id := range doc.DocumentDescribes {
		described[id] = true
	}
	for _, r := range doc.Relationships {
		if r.Element == "SPDXRef-DOCUMENT" && r.Type == "DESCRIBES" {
			described[r.Related] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		if digestRe.MatchString(d) && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, pkg := range doc.Packages {
		if !described[pkg.SPDXID] {
			continue
		}
		for _, ref := range pkg.ExternalRefs {
			if ref.ReferenceType != "purl" || !strings.HasPrefix(ref.ReferenceLocator, "pkg:oci/") {
				continue
			}
			_, ver, ok := strings.Cut(strings.SplitN(ref.ReferenceLocator, "?", 2)[0], "@")
			if ok {
				add(strings.Replace(ver, "%3A", ":", 1))
			}
		}
	}
	if _, d, ok := strings.Cut(doc.Name, "@"); ok {
		add(d)
	}
	return out, nil
}

// sbomFromAttestation extracts the SPDX predicate of a verified attestation
// whose subject is the pinned digest.
func sbomFromAttestation(file, digest string) ([]byte, error) {
	data, err := os.ReadFile(file) //nolint:gosec // path from the command line
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var subjects []string
	for {
		var env struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
		}
		if err := dec.Decode(&env); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("attestation: %w", err)
		}
		payload, err := base64.StdEncoding.DecodeString(env.Payload)
		if err != nil {
			return nil, fmt.Errorf("attestation payload: %w", err)
		}
		var st struct {
			PredicateType string `json:"predicateType"`
			Subject       []struct {
				Digest map[string]string `json:"digest"`
			} `json:"subject"`
			Predicate json.RawMessage `json:"predicate"`
		}
		if err := json.Unmarshal(payload, &st); err != nil {
			return nil, fmt.Errorf("attestation statement: %w", err)
		}
		if !strings.Contains(strings.ToLower(st.PredicateType), "spdx") {
			continue
		}
		for _, s := range st.Subject {
			d := "sha256:" + s.Digest["sha256"]
			subjects = append(subjects, d)
			if d != digest {
				continue
			}
			var buf bytes.Buffer
			if err := json.Indent(&buf, st.Predicate, "", "  "); err != nil {
				return nil, fmt.Errorf("attestation predicate: %w", err)
			}
			buf.WriteByte('\n')
			return buf.Bytes(), nil
		}
	}
	if len(subjects) == 0 {
		return nil, fmt.Errorf("attestation %s holds no SPDX SBOM", file)
	}
	return nil, fmt.Errorf("SBOM attestation subject %s differs from --digest %s", strings.Join(subjects, ", "), digest)
}
