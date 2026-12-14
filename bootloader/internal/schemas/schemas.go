// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package schemas

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"sigs.k8s.io/yaml"
)

//go:embed *.schema.json
var files embed.FS

const suffix = ".schema.json"

// Violation is one reason why a document does not match a schema. Path is the
// JSON pointer of the offending value in the document ("" for the root).
type Violation struct {
	Path    string
	Message string
}

func (v Violation) String() string {
	p := v.Path
	if p == "" {
		p = "/"
	}
	return p + ": " + v.Message
}

// ValidationError lists every violation found in a document.
type ValidationError struct {
	Schema     string
	Violations []Violation
}

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Violations))
	for _, v := range e.Violations {
		parts = append(parts, v.String())
	}
	return fmt.Sprintf("does not match %s: %s", e.Schema, strings.Join(parts, "; "))
}

// Violations returns the violations carried by err, or nil if err is not a
// validation error.
func Violations(err error) []Violation {
	var ve *ValidationError
	if errors.As(err, &ve) {
		return ve.Violations
	}
	return nil
}

type registry struct {
	once     sync.Once
	err      error
	compiler *jsonschema.Compiler
	ids      map[string]string // schema name -> $id
	mu       sync.Mutex
	compiled map[string]*jsonschema.Schema
}

var reg registry

func (r *registry) init() error {
	r.once.Do(func() {
		r.compiler = jsonschema.NewCompiler()
		r.compiler.DefaultDraft(jsonschema.Draft2020)
		r.compiler.AssertFormat()
		r.compiler.UseRegexpEngine(ecmaRegexp)
		r.ids = map[string]string{}
		r.compiled = map[string]*jsonschema.Schema{}
		entries, err := fs.ReadDir(files, ".")
		if err != nil {
			r.err = err
			return
		}
		for _, e := range entries {
			name, ok := strings.CutSuffix(e.Name(), suffix)
			if !ok {
				continue
			}
			raw, err := files.ReadFile(e.Name())
			if err != nil {
				r.err = err
				return
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				r.err = fmt.Errorf("%s: %w", e.Name(), err)
				return
			}
			m, ok := doc.(map[string]any)
			id, _ := m["$id"].(string)
			if !ok || id == "" {
				r.err = fmt.Errorf("%s: no $id", e.Name())
				return
			}
			if err := r.compiler.AddResource(id, doc); err != nil {
				r.err = fmt.Errorf("%s: %w", e.Name(), err)
				return
			}
			r.ids[name] = id
		}
	})
	return r.err
}

func (r *registry) schema(name, def string) (*jsonschema.Schema, error) {
	if err := r.init(); err != nil {
		return nil, err
	}
	id, ok := r.ids[name]
	if !ok {
		return nil, fmt.Errorf("unknown schema %q", name)
	}
	url := id
	if def != "" {
		url += "#/$defs/" + def
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.compiled[url]; ok {
		return s, nil
	}
	s, err := r.compiler.Compile(url)
	if err != nil {
		return nil, fmt.Errorf("compile %s: %w", name, err)
	}
	r.compiled[url] = s
	return s, nil
}

// Names returns the names of the embedded schemas, for example "lab-config".
func Names() []string {
	entries, _ := fs.ReadDir(files, ".")
	var names []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), suffix); ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// Raw returns the schema document as embedded.
func Raw(name string) ([]byte, error) {
	return files.ReadFile(name + suffix)
}

// Compile compiles the named schema.
func Compile(name string) (*jsonschema.Schema, error) {
	return reg.schema(name, "")
}

// Validate validates a decoded JSON value (as produced by encoding/json with
// UseNumber, or by DecodeJSON) against the named schema.
func Validate(name string, doc any) error {
	return validate(name, "", doc)
}

// ValidateJSON validates a JSON document against the named schema.
func ValidateJSON(name string, data []byte) error {
	doc, err := DecodeJSON(data)
	if err != nil {
		return err
	}
	return validate(name, "", doc)
}

// ValidateYAML validates a YAML document against the named schema.
func ValidateYAML(name string, data []byte) error {
	doc, err := DecodeYAML(data)
	if err != nil {
		return err
	}
	return validate(name, "", doc)
}

// ValidateDefJSON validates a JSON document against the definition def under
// $defs of the named schema, for example ("evidence-record", "checkResult").
func ValidateDefJSON(name, def string, data []byte) error {
	doc, err := DecodeJSON(data)
	if err != nil {
		return err
	}
	return validate(name, def, doc)
}

// DecodeJSON decodes a JSON document into the value form the validator expects.
func DecodeJSON(data []byte) (any, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	return doc, nil
}

// DecodeYAML decodes a YAML document into the value form the validator expects.
// Duplicate keys are refused.
func DecodeYAML(data []byte) (any, error) {
	j, err := yaml.YAMLToJSONStrict(data)
	if err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	return DecodeJSON(j)
}

func validate(name, def string, doc any) error {
	s, err := reg.schema(name, def)
	if err != nil {
		return err
	}
	if n, ok := doc.(json.Number); ok {
		doc = n
	}
	err = s.Validate(doc)
	if err == nil {
		return nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return err
	}
	label := name
	if def != "" {
		label += "#" + def
	}
	return &ValidationError{Schema: label, Violations: leaves(ve)}
}

// leaves flattens a validation error tree into its most specific causes.
func leaves(ve *jsonschema.ValidationError) []Violation {
	var out []Violation
	seen := map[string]bool{}
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			v := Violation{Path: pointer(e.InstanceLocation), Message: message(e)}
			if key := v.String(); !seen[key] {
				seen[key] = true
				out = append(out, v)
			}
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func message(e *jsonschema.ValidationError) string {
	if e.ErrorKind == nil {
		return "invalid"
	}
	u := e.BasicOutput()
	if u != nil && u.Error != nil {
		return u.Error.String()
	}
	return fmt.Sprint(e.ErrorKind)
}

// ecmaRegexp compiles schema patterns with ECMA-262 semantics, as JSON Schema
// requires (Go's RE2 has no lookahead, which the schemas use).
func ecmaRegexp(s string) (jsonschema.Regexp, error) {
	re, err := regexp2.Compile(s, regexp2.ECMAScript)
	if err != nil {
		return nil, err
	}
	re.MatchTimeout = time.Second
	return ecmaRe{re}, nil
}

type ecmaRe struct{ re *regexp2.Regexp }

func (r ecmaRe) MatchString(s string) bool {
	ok, err := r.re.MatchString(s)
	return err == nil && ok
}

func (r ecmaRe) String() string { return r.re.String() }

func pointer(loc []string) string {
	if len(loc) == 0 {
		return ""
	}
	parts := make([]string, len(loc))
	for i, p := range loc {
		parts[i] = strings.NewReplacer("~", "~0", "/", "~1").Replace(p)
	}
	return "/" + strings.Join(parts, "/")
}
