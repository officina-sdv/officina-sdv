// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/lockcheck"
)

const dep5Ncurses = `Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: ncurses

Files: *
Copyright: 1998-2025 Free Software Foundation, Inc.
License: X11

Files: debian/*
Copyright: 2011 Sven Joachim
License: GPL-2+

License: X11
 Permission is hereby granted ...

License: GPL-2+
 This program is free software ...
`

const freeFormPython = `This is the Debian GNU/Linux prepackaged version of the Python programming
language.

Copyright notice (as found in LICENSE in the original source).

PSF LICENSE AGREEMENT FOR PYTHON 3.13
1. This LICENSE AGREEMENT is between the Python Software Foundation ...
`

// arMember writes one member of a Debian ar archive.
func arMember(b *bytes.Buffer, name string, data []byte) {
	fmt.Fprintf(b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name+"/", 0, 0, 0, "100644", len(data))
	b.Write(data)
	if len(data)%2 == 1 {
		b.WriteByte('\n')
	}
}

// deb builds a .deb whose data archive holds a copyright file, or a
// symbolic link of the package's documentation directory to another one.
func deb(t *testing.T, pkg, copyright, docLink string) []byte {
	t.Helper()
	var data bytes.Buffer
	gz := gzip.NewWriter(&data)
	tw := tar.NewWriter(gz)
	dir := "./usr/share/doc/" + pkg
	if docLink != "" {
		if err := tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeSymlink, Linkname: docLink, Mode: 0o777}); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := tw.WriteHeader(&tar.Header{Name: dir + "/copyright", Mode: 0o644, Size: int64(len(copyright))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, copyright); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	arMember(&b, "debian-binary", []byte("2.0\n"))
	arMember(&b, "control.tar.gz", []byte{})
	arMember(&b, "data.tar.gz", data.Bytes())
	return b.Bytes()
}

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := io.WriteString(gz, s); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

type snapshotFixture struct {
	main, security *httptest.Server
	served         []string
}

func newSnapshots(t *testing.T) *snapshotFixture {
	t.Helper()
	f := &snapshotFixture{}
	files := map[string][]byte{
		"/dists/trixie/main/binary-amd64/Packages.gz": gzipped(t, "Package: libncursesw6\nVersion: 6.5+20250216-2\nFilename: pool/main/n/ncurses/libncursesw6_6.5+20250216-2_amd64.deb\n\n"+
			"Package: python3-minimal\nVersion: 3.13.5-1\nFilename: pool/main/p/python3-defaults/python3-minimal_3.13.5-1_amd64.deb\n\n"+
			"Package: python3\nVersion: 3.13.5-1\nFilename: pool/main/p/python3-defaults/python3_3.13.5-1_amd64.deb\n\n"),
		"/pool/main/n/ncurses/libncursesw6_6.5+20250216-2_amd64.deb":       deb(t, "libncursesw6", dep5Ncurses, ""),
		"/pool/main/p/python3-defaults/python3-minimal_3.13.5-1_amd64.deb": deb(t, "python3-minimal", "", "python3"),
		"/pool/main/p/python3-defaults/python3_3.13.5-1_amd64.deb":         deb(t, "python3", freeFormPython, ""),
	}
	security := map[string][]byte{
		"/dists/trixie-security/main/binary-amd64/Packages.gz": gzipped(t, "Package: openssh-client\nVersion: 1:10.0p1-7+deb13u4\nFilename: pool/updates/main/o/openssh/openssh-client_10.0p1-7+deb13u4_amd64.deb\n\n"),
	}
	serve := func(m map[string][]byte) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.served = append(f.served, r.URL.Path)
			b, ok := m[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		}))
		t.Cleanup(s.Close)
		return s
	}
	f.main, f.security = serve(files), serve(security)
	return f
}

const genSBOM = `{"spdxVersion":"SPDX-2.3","packages":[
{"name":"openssh-client","versionInfo":"1:10.0p1-7+deb13u4","licenseConcluded":"BSD-2-Clause","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/openssh-client@1:10.0p1-7+deb13u4"}]},
{"name":"libncursesw6","versionInfo":"6.5+20250216-2","licenseConcluded":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/libncursesw6@6.5+20250216-2"}]},
{"name":"python3-minimal","versionInfo":"3.13.5-1","licenseConcluded":"NOASSERTION","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/python3-minimal@3.13.5-1"}]}
]}`

func genRepo(t *testing.T) (string, lockcheck.InventoryInput, *snapshotFixture) {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) string {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	inv := write(lockcheck.Inventory, "# SPDX-License-Identifier: Apache-2.0\n# yamllint disable rule:line-length\nimage: officina-bootloader\n"+
		"pythonPackages:\n  - name: resolvelib\n    version: \"1.2.1\"\n    licence: \"ISC\"\n"+
		"distributionPackages:\n  base:\n    - name: zlib1g\n      version: \"1\"\n      licence: \"Zlib\"\n"+
		"  # Packages installed from the pinned snapshot; old comment.\n  snapshot: []\n")
	list := write(lockcheck.DeployerPackages, "# SPDX-License-Identifier: Apache-2.0\nlibncursesw6 6.5+20250216-2\nopenssh-client 1:10.0p1-7+deb13u4\npython3-minimal 3.13.5-1\n")
	sbom := write("deployer.spdx.json", genSBOM)
	f := newSnapshots(t)
	in := lockcheck.InventoryInput{Inventory: inv, PackageList: list, SBOM: sbom, Arch: "amd64",
		Snapshots: []lockcheck.Snapshot{{URL: f.main.URL + "/", Suite: "trixie"}, {URL: f.security.URL + "/", Suite: "trixie-security"}}}
	return root, in, f
}

// The generator takes each snapshot package's licence from the SBOM, and
// from the package's Debian copyright file in the pinned snapshot where the
// SBOM says NOASSERTION; it rewrites only the snapshot list.
func TestGenerateInventory(t *testing.T) {
	root, in, f := genRepo(t)
	out, pkgs, err := lockcheck.GenerateInventory(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{
		"libncursesw6":    {"X11 AND GPL-2.0-or-later", "debian-copyright"},
		"openssh-client":  {"BSD-2-Clause", "sbom"},
		"python3-minimal": {"PSF-2.0", "debian-copyright"},
	}
	if len(pkgs) != len(want) {
		t.Fatalf("packages %+v", pkgs)
	}
	for _, p := range pkgs {
		w := want[p.Name]
		if p.Licence != w[0] || p.Source != w[1] {
			t.Errorf("%s: licence %q from %q, want %q from %q", p.Name, p.Licence, p.Source, w[0], w[1])
		}
	}
	s := string(out)
	for _, keep := range []string{"name: resolvelib", "name: zlib1g", "# yamllint disable rule:line-length"} {
		if !strings.Contains(s, keep) {
			t.Errorf("the rest of the inventory was not kept: lacks %q\n%s", keep, s)
		}
	}
	if strings.Contains(s, "old comment") || strings.Contains(s, "snapshot: []") {
		t.Errorf("the old snapshot list was kept:\n%s", s)
	}
	for _, line := range []string{`licence: "X11 AND GPL-2.0-or-later"`, "licenceSource: debian-copyright", `version: "1:10.0p1-7+deb13u4"`} {
		if !strings.Contains(s, line) {
			t.Errorf("inventory lacks %q:\n%s", line, s)
		}
	}
	for _, p := range f.served {
		if strings.Contains(p, "openssh") && strings.HasSuffix(p, ".deb") {
			t.Error("a package whose SBOM licence is known was downloaded")
		}
	}
	// What the generator writes passes the lock check.
	if err := os.WriteFile(in.Inventory, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if findings, err := lockcheck.CheckInventory(root); err != nil || len(findings) != 0 {
		t.Errorf("generated inventory: findings %v, err %v", findings, err)
	}
}

// A package of the list that the snapshot does not hold, at its version,
// is an error naming it.
func TestGenerateInventoryNeedsThePinnedPackage(t *testing.T) {
	_, in, _ := genRepo(t)
	if err := os.WriteFile(in.PackageList, []byte("libncursesw6 6.5+20250216-9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := lockcheck.GenerateInventory(context.Background(), in); err == nil || !strings.Contains(err.Error(), "libncursesw6 6.5+20250216-9") {
		t.Errorf("error %v", err)
	}
}

// Debian copyright files: the License short names of a machine-readable
// file map to SPDX; a free-form file gives the licences its text names.
func TestCopyrightLicence(t *testing.T) {
	for name, c := range map[string]struct{ text, want string }{
		"machine-readable": {dep5Ncurses, "X11 AND GPL-2.0-or-later"},
		"expression": {"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nLicense: GPL-2+ or Artistic\n\nFiles: lib/*\nLicense: BSD-3-clause\n",
			"GPL-2.0-or-later AND Artistic-1.0 AND BSD-3-Clause"},
		"MIT/X11":      {"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nLicense: MIT/X11\n\nFiles: test/*\nLicense: X11\n", "X11"},
		"unknown name": {"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\nFiles: *\nLicense: Ncurses-special\n", "LicenseRef-Ncurses-special"},
		"free-form":    {freeFormPython, "PSF-2.0"},
	} {
		got, err := lockcheck.CopyrightLicence([]byte(c.text))
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", name, got, err, c.want)
		}
	}
	if _, err := lockcheck.CopyrightLicence([]byte("All rights reserved.\n")); err == nil {
		t.Error("a copyright file that names no licence was accepted")
	}
}

// ci.lockcheck refuses a snapshot package whose licence is NOASSERTION.
func TestInventoryRefusesNoAssertion(t *testing.T) {
	root := bomRepo(t)
	writeInventory(t, root, [3]string{"python3", "3.13.5-1", "NOASSERTION"}, [3]string{"openssh-client", "1:10.0p1-7", "BSD-2-Clause"})
	f, err := lockcheck.CheckInventory(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 1 || !strings.Contains(f[0].Message, "python3 has no licence") {
		t.Errorf("findings %v", f)
	}
}
