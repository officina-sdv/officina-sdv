// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Where an inventory licence comes from.
const (
	SourceSBOM      = "sbom"
	SourceCopyright = "debian-copyright"
)

// Snapshot is a pinned distribution snapshot and its suite.
type Snapshot struct {
	// URL is the snapshot's archive root, ending in a slash.
	URL string
	// Suite is the distribution suite, for example trixie or trixie-security.
	Suite string
}

// InventoryInput is what the licence-inventory generator reads.
type InventoryInput struct {
	// Inventory is the licence inventory to rewrite.
	Inventory string
	// PackageList is bootloader/distribution-packages.txt.
	PackageList string
	// SBOM is the SPDX SBOM of the deployer image built from the commit.
	SBOM string
	// Snapshots are the pinned snapshots the image installs from.
	Snapshots []Snapshot
	// Arch is the Debian architecture, for example amd64.
	Arch string
	// Get fetches a URL; an HTTP GET when nil.
	Get func(ctx context.Context, url string) ([]byte, error)
}

func httpGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// indexEntry is one package of a snapshot's package index.
type indexEntry struct {
	name, version, url string
}

type snapshotIndex []indexEntry

func (ix snapshotIndex) find(name, version string) (indexEntry, bool) {
	for _, e := range ix {
		if e.name == name && (version == "" || e.version == version) {
			return e, true
		}
	}
	return indexEntry{}, false
}

func loadIndex(ctx context.Context, in InventoryInput) (snapshotIndex, error) {
	var ix snapshotIndex
	for _, s := range in.Snapshots {
		// The gzip index where the archive has one, else the xz one (the
		// security archive publishes only that).
		u := s.URL + "dists/" + s.Suite + "/main/binary-" + in.Arch + "/Packages"
		var index io.Reader
		if data, err := in.Get(ctx, u+".gz"); err == nil {
			zr, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return nil, fmt.Errorf("%s.gz: %w", u, err)
			}
			index = zr
		} else if data, xerr := in.Get(ctx, u+".xz"); xerr == nil {
			out, err := decompress(ctx, "xz", data)
			if err != nil {
				return nil, fmt.Errorf("%s.xz: %w", u, err)
			}
			index = bytes.NewReader(out)
		} else {
			return nil, fmt.Errorf("package index: %w", err)
		}
		sc := bufio.NewScanner(index)
		sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
		var e indexEntry
		flush := func() {
			if e.name != "" && e.url != "" {
				ix = append(ix, e)
			}
			e = indexEntry{}
		}
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				flush()
			case strings.HasPrefix(line, "Package: "):
				e.name = strings.TrimPrefix(line, "Package: ")
			case strings.HasPrefix(line, "Version: "):
				e.version = strings.TrimPrefix(line, "Version: ")
			case strings.HasPrefix(line, "Filename: "):
				e.url = s.URL + strings.TrimPrefix(line, "Filename: ")
			}
		}
		flush()
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", u, err)
		}
	}
	return ix, nil
}

// debData returns the uncompressed data archive of a .deb.
func debData(ctx context.Context, deb []byte) ([]byte, error) {
	if !bytes.HasPrefix(deb, []byte("!<arch>\n")) {
		return nil, errors.New("not a Debian package")
	}
	r := deb[8:]
	for len(r) >= 60 {
		hdr := r[:60]
		name := strings.TrimSuffix(strings.TrimSpace(string(hdr[:16])), "/")
		var size int
		if _, err := fmt.Sscanf(strings.TrimSpace(string(hdr[48:58])), "%d", &size); err != nil || size < 0 || 60+size > len(r) {
			return nil, errors.New("malformed Debian package")
		}
		body := r[60 : 60+size]
		r = r[60+size:]
		if size%2 == 1 && len(r) > 0 {
			r = r[1:]
		}
		switch name {
		case "data.tar":
			return body, nil
		case "data.tar.gz":
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				return nil, err
			}
			return io.ReadAll(zr)
		case "data.tar.xz":
			return decompress(ctx, "xz", body)
		case "data.tar.zst":
			return decompress(ctx, "zstd", body)
		}
	}
	return nil, errors.New("the Debian package has no data archive")
}

// decompress runs xz or zstd on data.
func decompress(ctx context.Context, tool string, data []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, tool, "-dc")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s -dc: %w", tool, err)
	}
	return out, nil
}

// docTree holds the files and links below usr/share/doc of a package.
type docTree struct {
	files map[string][]byte
	links map[string]string
}

func readDocTree(data []byte) (docTree, error) {
	t := docTree{files: map[string][]byte{}, links: map[string]string{}}
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return t, nil
		}
		if err != nil {
			return t, err
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		if !strings.HasPrefix(name, "usr/share/doc/") {
			continue
		}
		switch h.Typeflag {
		case tar.TypeSymlink:
			t.links[name] = h.Linkname
		case tar.TypeReg:
			b, err := io.ReadAll(io.LimitReader(tr, 4*1024*1024))
			if err != nil {
				return t, err
			}
			t.files[name] = b
		}
	}
}

// copyrightOf returns the Debian copyright file of a package of the
// snapshot: from its own .deb, following a documentation directory that
// links to another package of the snapshot.
func copyrightOf(ctx context.Context, in InventoryInput, ix snapshotIndex, name, version string, depth int) ([]byte, error) {
	if depth > 3 {
		return nil, fmt.Errorf("%s: documentation links too deep", name)
	}
	e, ok := ix.find(name, version)
	if !ok {
		return nil, fmt.Errorf("%s %s is not in the pinned snapshot", name, version)
	}
	deb, err := in.Get(ctx, e.url)
	if err != nil {
		return nil, err
	}
	data, err := debData(ctx, deb)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.url, err)
	}
	tree, err := readDocTree(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.url, err)
	}
	p := "usr/share/doc/" + name + "/copyright"
	for i := 0; i < 4; i++ {
		if b, ok := tree.files[p]; ok {
			return b, nil
		}
		if target, ok := tree.links[p]; ok {
			p = strings.TrimPrefix(path.Clean(path.Join(path.Dir("/"+p), target)), "/")
			continue
		}
		if target, ok := tree.links["usr/share/doc/"+name]; ok {
			other := path.Base(target)
			// Another package's documentation, from the same snapshot:
			// the same version when it has one, else the one there.
			if _, ok := ix.find(other, version); ok {
				return copyrightOf(ctx, in, ix, other, version, depth+1)
			}
			return copyrightOf(ctx, in, ix, other, "", depth+1)
		}
		break
	}
	return nil, fmt.Errorf("%s %s has no copyright file", name, e.version)
}

// debianLicences maps Debian copyright short names to SPDX identifiers.
var debianLicences = map[string]string{
	"apache-2": "Apache-2.0", "apache-2.0": "Apache-2.0", "artistic": "Artistic-1.0", "artistic-2.0": "Artistic-2.0",
	"bsd-2-clause": "BSD-2-Clause", "bsd-3-clause": "BSD-3-Clause", "bsd-4-clause": "BSD-4-Clause",
	"expat": "MIT", "mit": "MIT", "x11": "X11", "mit/x11": "X11", "isc": "ISC", "zlib": "Zlib", "cc0-1.0": "CC0-1.0",
	"gpl-1": "GPL-1.0-only", "gpl-1+": "GPL-1.0-or-later", "gpl-2": "GPL-2.0-only", "gpl-2+": "GPL-2.0-or-later",
	"gpl-3": "GPL-3.0-only", "gpl-3+": "GPL-3.0-or-later", "lgpl-2": "LGPL-2.0-only", "lgpl-2+": "LGPL-2.0-or-later",
	"lgpl-2.1": "LGPL-2.1-only", "lgpl-2.1+": "LGPL-2.1-or-later", "lgpl-3": "LGPL-3.0-only", "lgpl-3+": "LGPL-3.0-or-later",
	"gfdl-1.2": "GFDL-1.2-only", "gfdl-1.2+": "GFDL-1.2-or-later", "gfdl-1.3": "GFDL-1.3-only", "gfdl-1.3+": "GFDL-1.3-or-later",
	"mpl-1.1": "MPL-1.1", "mpl-2.0": "MPL-2.0", "psf-2": "PSF-2.0", "psf-2.0": "PSF-2.0", "python": "Python-2.0",
	"python-2.0": "Python-2.0", "public-domain": "LicenseRef-public-domain", "curl": "curl", "openssl": "OpenSSL",
}

var (
	licenceSplitRE  = regexp.MustCompile(`(?i)\s+(?:or|and)\s+|\s*,\s*`)
	licenceWithRE   = regexp.MustCompile(`(?i)\s+with\s+.*$`)
	licenceRefCharR = regexp.MustCompile(`[^A-Za-z0-9.-]+`)
)

func spdxOf(short string) string {
	short = strings.TrimSpace(licenceWithRE.ReplaceAllString(short, ""))
	if id, ok := debianLicences[strings.ToLower(short)]; ok {
		return id
	}
	return "LicenseRef-" + strings.Trim(licenceRefCharR.ReplaceAllString(short, "-"), "-")
}

// freeFormLicences are licences a free-form copyright file names, by a
// phrase of its text.
var freeFormLicences = []struct{ phrase, id string }{
	{"psf license agreement", "PSF-2.0"},
	{"python software foundation license", "PSF-2.0"},
	{"/usr/share/common-licenses/gpl-2", "GPL-2.0-only"},
	{"/usr/share/common-licenses/gpl-3", "GPL-3.0-only"},
	{"/usr/share/common-licenses/lgpl-2.1", "LGPL-2.1-only"},
	{"/usr/share/common-licenses/apache-2.0", "Apache-2.0"},
	{"permission is hereby granted, free of charge", "MIT"},
}

// CopyrightLicence returns the licence of a Debian copyright file as an
// SPDX expression: every License short name of a machine-readable file, or
// the licences a free-form file names.
func CopyrightLicence(text []byte) (string, error) {
	s := string(text)
	var ids []string
	seen := map[string]bool{}
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	first := strings.TrimSpace(strings.SplitN(strings.TrimLeft(s, "\n"), "\n", 2)[0])
	if strings.HasPrefix(first, "Format:") && strings.Contains(first, "copyright-format") {
		for _, para := range strings.Split(s, "\n\n") {
			if !strings.Contains("\n"+para, "\nFiles:") {
				continue
			}
			for _, line := range strings.Split(para, "\n") {
				v, ok := strings.CutPrefix(line, "License:")
				if !ok {
					continue
				}
				for _, short := range licenceSplitRE.Split(strings.TrimSpace(v), -1) {
					if short != "" {
						add(spdxOf(short))
					}
				}
			}
		}
	} else {
		lower := strings.ToLower(s)
		for _, f := range freeFormLicences {
			if strings.Contains(lower, f.phrase) {
				add(f.id)
			}
		}
	}
	if len(ids) == 0 {
		return "", errors.New("the copyright file names no licence")
	}
	return strings.Join(ids, " AND "), nil
}

const snapshotComment = `  # Packages installed from the pinned snapshot, as listed in
  # bootloader/distribution-packages.txt. Written by make licence-inventory:
  # each licence comes from the image's SPDX SBOM or, where the SBOM names
  # none, from the package's Debian copyright file in the pinned snapshot
  # (licenceSource). ci.lockcheck compares this list with the package list.
`

// GenerateInventory writes the snapshot list of the licence inventory: every
// package of the package list with the licence of the deployer image's SBOM,
// or of its Debian copyright file in the pinned snapshot where the SBOM says
// NOASSERTION or nothing. The rest of the inventory is kept as it is.
func GenerateInventory(ctx context.Context, in InventoryInput) ([]byte, []InventoryPackage, error) {
	if in.Get == nil {
		in.Get = httpGet
	}
	data, err := os.ReadFile(in.PackageList) //nolint:gosec // named by the maintainer
	if err != nil {
		return nil, nil, err
	}
	list, err := ParsePackageList(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", DeployerPackages, err)
	}
	sbomData, err := os.ReadFile(in.SBOM) //nolint:gosec // named by the maintainer
	if err != nil {
		return nil, nil, err
	}
	pkgs, err := ParseSBOM(sbomData)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", in.SBOM, err)
	}
	fromSBOM := map[string]string{}
	for _, p := range pkgs {
		if p.Type == "deb" && !unknownLicence(p.Licence) {
			fromSBOM[p.Name+" "+p.Version] = p.Licence
		}
	}
	names := make([]string, 0, len(list))
	for n := range list {
		names = append(names, n)
	}
	sort.Strings(names)
	var ix snapshotIndex
	var out []InventoryPackage
	for _, n := range names {
		v := list[n]
		if lic, ok := fromSBOM[n+" "+v]; ok {
			out = append(out, InventoryPackage{Name: n, Version: v, Licence: lic, Source: SourceSBOM})
			continue
		}
		if ix == nil {
			if ix, err = loadIndex(ctx, in); err != nil {
				return nil, nil, err
			}
		}
		text, err := copyrightOf(ctx, in, ix, n, v, 0)
		if err != nil {
			return nil, nil, err
		}
		lic, err := CopyrightLicence(text)
		if err != nil {
			return nil, nil, fmt.Errorf("%s %s: %w", n, v, err)
		}
		out = append(out, InventoryPackage{Name: n, Version: v, Licence: lic, Source: SourceCopyright})
	}

	inv, err := os.ReadFile(in.Inventory) //nolint:gosec // named by the maintainer
	if err != nil {
		return nil, nil, err
	}
	lines := strings.SplitAfter(string(inv), "\n")
	start := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "  snapshot:") {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, nil, fmt.Errorf("%s has no distributionPackages.snapshot list", in.Inventory)
	}
	end := start + 1
	for end < len(lines) && (strings.TrimSpace(lines[end]) == "" || strings.HasPrefix(lines[end], "    ")) {
		end++
	}
	for start > 0 && strings.HasPrefix(lines[start-1], "  #") {
		start--
	}
	var b strings.Builder
	b.WriteString(snapshotComment)
	b.WriteString("  snapshot:\n")
	for _, p := range out {
		fmt.Fprintf(&b, "    - name: %s\n      version: %q\n      licence: %q\n      licenceSource: %s\n", p.Name, p.Version, p.Licence, p.Source)
	}
	result := strings.Join(lines[:start], "") + b.String() + strings.Join(lines[end:], "")
	return []byte(result), out, nil
}
