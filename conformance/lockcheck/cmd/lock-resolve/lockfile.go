// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/bootloader/schemas"
)

const defaultLock = "charts/officina-sdv/components.lock.yaml"

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

func asUsage(err error, target *usageError) bool { return errors.As(err, target) }

// common holds the flags shared by every command.
type common struct {
	repo     string
	lock     string
	insecure multiFlag
	scanner  string
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*m = append(*m, p)
		}
	}
	return nil
}

func newFlagSet(name string, stderr io.Writer, c *common) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.repo, "repo", ".", "repository root")
	fs.StringVar(&c.lock, "lock", defaultLock, "component lock, relative to the repository root")
	fs.Var(&c.insecure, "insecure-registry", "registry host reached over plain HTTP (local test registries only)")
	fs.StringVar(&c.scanner, "scanner", "trivy", "lock entry name of the SBOM scanner")
	return fs
}

func (c *common) path(rel string) string {
	if filepath.IsAbs(rel) {
		return rel
	}
	return filepath.Join(c.repo, rel)
}

// component is the read view of one lock entry.
type component struct {
	Name      string `yaml:"name"`
	Kind      string `yaml:"kind"`
	Version   string `yaml:"version"`
	Source    string `yaml:"source"`
	Digest    string `yaml:"digest"`
	Licence   string `yaml:"licence"`
	Stage     string `yaml:"stage"`
	BuiltFrom string `yaml:"builtFrom"`
	Chart     struct {
		Name string `yaml:"name"`
	} `yaml:"chart"`
	SBOM struct {
		Path   string `yaml:"path"`
		SHA256 string `yaml:"sha256"`
	} `yaml:"sbom"`
}

// lockFile is the lock as a YAML node tree, so that comments and order survive
// an update.
type lockFile struct {
	path  string
	doc   yaml.Node
	items []*yaml.Node
}

func loadLock(path string) (*lockFile, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // path from the command line
	if err != nil {
		return nil, err
	}
	l := &lockFile{path: path}
	if err := yaml.Unmarshal(raw, &l.doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(l.doc.Content) != 1 || l.doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: not a mapping", path)
	}
	seq := mapGet(l.doc.Content[0], "components")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("%s: no components list", path)
	}
	l.items = seq.Content
	return l, nil
}

func (l *lockFile) components() ([]component, error) {
	out := make([]component, len(l.items))
	for i, n := range l.items {
		if err := n.Decode(&out[i]); err != nil {
			return nil, fmt.Errorf("components[%d]: %w", i, err)
		}
	}
	return out, nil
}

func (l *lockFile) find(name string) (*yaml.Node, *component, error) {
	comps, err := l.components()
	if err != nil {
		return nil, nil, err
	}
	for i := range comps {
		if comps[i].Name == name {
			return l.items[i], &comps[i], nil
		}
	}
	return nil, nil, nil
}

func (l *lockFile) appendEntry(fields [][2]string) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, f := range fields {
		mapSet(m, f[0], f[1])
	}
	seq := mapGet(l.doc.Content[0], "components")
	seq.Content = append(seq.Content, m)
	l.items = seq.Content
	return m
}

func (l *lockFile) encode() ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&l.doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// save validates the lock against its schema and writes it atomically.
func (l *lockFile) save() error {
	data, err := l.encode()
	if err != nil {
		return err
	}
	if err := validateLock(data); err != nil {
		return err
	}
	return writeFileAtomic(l.path, data)
}

func validateLock(data []byte) error {
	if err := schemas.ValidateYAML("components-lock", data); err != nil {
		return fmt.Errorf("lock not written: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // repository directories
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".lock-resolve-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil { //nolint:gosec // repository files are world-readable
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// mapSet sets a string value. Hex strings are quoted so that they never read
// back as numbers.
func mapSet(m *yaml.Node, key, value string) {
	v := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
	if isHex(value) {
		v.Style = yaml.DoubleQuotedStyle
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			v.HeadComment, v.LineComment = m.Content[i+1].HeadComment, m.Content[i+1].LineComment
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
}

// mapChild returns the mapping under key, replacing any other value.
func mapChild(m *yaml.Node, key string) *yaml.Node {
	if c := mapGet(m, key); c != nil && c.Kind == yaml.MappingNode {
		return c
	}
	c := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = c
			return c
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, c)
	return c
}

func isHex(s string) bool {
	if len(s) < 7 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func cmdGet(args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("get", stderr, &c)
	if err := fs.Parse(args); err != nil {
		return usagef("%v", err)
	}
	if fs.NArg() != 2 {
		return usagef("get needs <name> <field>")
	}
	l, err := loadLock(c.path(c.lock))
	if err != nil {
		return err
	}
	n, _, err := l.find(fs.Arg(0))
	if err != nil {
		return err
	}
	if n == nil {
		return fmt.Errorf("no lock entry %q", fs.Arg(0))
	}
	for _, part := range strings.Split(fs.Arg(1), ".") {
		if n.Kind != yaml.MappingNode {
			n = nil
			break
		}
		n = mapGet(n, part)
		if n == nil {
			break
		}
	}
	if n == nil || n.Kind != yaml.ScalarNode {
		return fmt.Errorf("entry %q has no field %q", fs.Arg(0), fs.Arg(1))
	}
	_, err = fmt.Fprintln(stdout, n.Value)
	return err
}
