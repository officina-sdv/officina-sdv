// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

// DefaultGitURL is the repository that GitOps reconciles from when the lab
// configuration names none.
const DefaultGitURL = "https://github.com/officina-sdv/officina-sdv.git"

// Documented defaults of the lab configuration.
const (
	DefaultPool                = "platform"
	DefaultEvidenceRetention   = 1095
	DefaultSecretsMaxAgeDays   = 30
	defaultControlPlaneServers = 3
	exitInvalidConfiguration   = 2
)

// Defaults holds the defaults that depend on the deployer build.
type Defaults struct {
	// GitRevision is the commit the deployer image was built from.
	GitRevision string
}

// Config is a validated lab configuration with every default applied.
type Config struct {
	APIVersion           string               `json:"apiVersion"`
	Kind                 string               `json:"kind"`
	Lab                  Lab                  `json:"lab"`
	Ingress              Ingress              `json:"ingress"`
	Servers              []Server             `json:"servers"`
	CertificateAuthority CertificateAuthority `json:"certificateAuthority"`
	Administrator        Administrator        `json:"administrator"`
	Access               Access               `json:"access"`
	Git                  Git                  `json:"git"`
	Evidence             Evidence             `json:"evidence"`
	Secrets              Secrets              `json:"secrets"`
	PoC                  PoC                  `json:"poc"`
	Conformance          Conformance          `json:"conformance"`
	// Profile is the lab profile: small, minimum (the default) or reference.
	Profile string `json:"profile"`
	// ExistingCluster is set on a test lab whose platform stages install
	// onto an existing local cluster; it has no servers and no access then.
	ExistingCluster *ExistingCluster `json:"existingCluster,omitempty"`
}

// PoC contains narrowly scoped, default-disabled isolated lab policies.
type PoC struct {
	CephAuthWarningReadiness CephAuthWarningReadiness `json:"cephAuthWarningReadiness"`
}

// CephAuthWarningReadiness preserves every data-health gate and warning.
type CephAuthWarningReadiness struct {
	Enabled bool `json:"enabled"`
}

// ExistingCluster is an existing local cluster created with kind.
type ExistingCluster struct {
	// Kubeconfig is the cluster's administrator credential, used only to
	// obtain the deployer's short-lived client certificate.
	Kubeconfig SecretFileRef `json:"kubeconfig"`
	// CephDevices are the loop devices of the object-store daemons, one
	// per node.
	CephDevices []CephDevice `json:"cephDevices"`
}

// CephDevice is the loop device of one node's object-store daemon.
type CephDevice struct {
	Node   string `json:"node"`
	Device string `json:"device"`
}

// Target is TargetKind for a lab on an existing cluster and TargetServers
// otherwise.
func (c *Config) Target() string {
	if c.ExistingCluster != nil {
		return TargetKind
	}
	return TargetServers
}

// Conformance marks a test lab. Its default is false: a lab gets the inputs
// that only the conformance scenarios need (a secret-store role, a gateway
// listener, the conformance chart and the matching rights of the GitOps
// controller) only when its configuration asks for them.
type Conformance struct {
	Enabled bool `json:"enabled"`
	// HandshakeImage is a test-only officina-handshake image by digest,
	// used on a test lab while the component lock has no released one.
	HandshakeImage string `json:"handshakeImage,omitempty"`
}

// Lab names the lab and its DNS zone.
type Lab struct {
	Name    string `json:"name"`
	DNSZone string `json:"dnsZone"`
}

// Ingress is the address that the wildcard DNS record points to.
type Ingress struct {
	Address string `json:"address"`
}

// Server is one lab server.
type Server struct {
	Hostname     string `json:"hostname"`
	Address      string `json:"address"`
	Pool         string `json:"pool"`
	ControlPlane bool   `json:"controlPlane"`
}

// SecretFileRef names a secret by its path inside the deployer container.
type SecretFileRef struct {
	Path string `json:"path"`
}

// CertificateAuthority is the intermediate CA that issues every lab certificate.
type CertificateAuthority struct {
	Certificate string        `json:"certificate"`
	PrivateKey  SecretFileRef `json:"privateKey"`
}

// Administrator is the first platform administrator.
type Administrator struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// Access is how the deployer reaches the servers over SSH.
type Access struct {
	User          string        `json:"user"`
	SSHPrivateKey SecretFileRef `json:"sshPrivateKey"`
	KnownHosts    string        `json:"knownHosts"`
}

// Git is the repository and commit that GitOps reconciles.
type Git struct {
	URL      string `json:"url"`
	Revision string `json:"revision"`
}

// Evidence holds the retention of the write-once buckets.
type Evidence struct {
	RetentionDays int `json:"retentionDays"`
}

// Secrets holds the maximum age of generated secrets.
type Secrets struct {
	MaxAgeDays int `json:"maxAgeDays"`
}

// FieldError is one refused field. Field is the dotted path of the field, with
// list indices in brackets. Neither part ever holds file content.
type FieldError struct {
	Field  string
	Reason string
}

func (e FieldError) String() string { return e.Field + ": " + e.Reason }

// ValidationError lists every refused field of a lab configuration.
type ValidationError struct {
	// Source names the file, when the configuration was read from one.
	Source string
	Errors []FieldError
}

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Errors))
	for _, fe := range e.Errors {
		parts = append(parts, fe.String())
	}
	prefix := "invalid lab configuration"
	if e.Source != "" {
		prefix += " " + e.Source
	}
	return prefix + ": " + strings.Join(parts, "; ")
}

// ExitCode is the exit status of a refused configuration.
func (e *ValidationError) ExitCode() int { return exitInvalidConfiguration }

func refused(errs ...FieldError) *ValidationError {
	return &ValidationError{Errors: errs}
}

// LoadFile reads and validates the lab configuration at path.
func LoadFile(path string, d Defaults) (*Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path is the operator's own --config flag
	if err != nil {
		reason := "cannot be read"
		if errors.Is(err, os.ErrNotExist) {
			reason = "does not exist"
		}
		return nil, &ValidationError{Source: path, Errors: []FieldError{{Field: "--config", Reason: "file " + path + " " + reason}}}
	}
	cfg, err := Load(data, d)
	var ve *ValidationError
	if errors.As(err, &ve) {
		ve.Source = path
	}
	return cfg, err
}

// Load parses and validates a lab configuration and applies the defaults.
// Every error is a *ValidationError and holds no content of the document.
func Load(data []byte, d Defaults) (*Config, error) {
	j, err := yaml.YAMLToJSONStrict(data)
	if err != nil {
		return nil, refused(FieldError{Field: "(document)", Reason: "is not a valid YAML document" + yamlLine(err)})
	}
	var doc any
	dec := json.NewDecoder(bytes.NewReader(j))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, refused(FieldError{Field: "(document)", Reason: "is not a valid YAML document"})
	}
	root, ok := doc.(map[string]any)
	if !ok {
		return nil, refused(FieldError{Field: "(document)", Reason: "must be a mapping"})
	}
	if errs := findSecretMaterial(root); len(errs) > 0 {
		return nil, refused(errs...)
	}
	if errs := validate(root); len(errs) > 0 {
		return nil, refused(errs...)
	}
	if errs := validateSchema(root); len(errs) > 0 {
		return nil, refused(errs...)
	}
	return decode(root, d)
}

// yamlLine keeps only the line number of a YAML parser error, because the rest
// of the message may quote the document.
func yamlLine(err error) string {
	msg := err.Error()
	i := strings.Index(msg, "line ")
	if i < 0 {
		return ""
	}
	n := 0
	for _, r := range msg[i+len("line "):] {
		if r < '0' || r > '9' {
			break
		}
		n++
	}
	if n == 0 {
		return ""
	}
	return " (" + msg[i:i+len("line ")+n] + ")"
}

// rawServer keeps controlPlane as a pointer, so that an explicit value can be
// told apart from the default.
type rawServer struct {
	Hostname     string `json:"hostname"`
	Address      string `json:"address"`
	Pool         string `json:"pool"`
	ControlPlane *bool  `json:"controlPlane"`
}

func decode(root map[string]any, d Defaults) (*Config, error) {
	j, err := json.Marshal(root)
	if err != nil {
		return nil, refused(FieldError{Field: "(document)", Reason: "cannot be decoded"})
	}
	var cfg Config
	if err := json.Unmarshal(j, &cfg); err != nil {
		return nil, refused(FieldError{Field: "(document)", Reason: "cannot be decoded"})
	}
	var raw struct {
		Servers []rawServer `json:"servers"`
	}
	if err := json.Unmarshal(j, &raw); err != nil {
		return nil, refused(FieldError{Field: "servers", Reason: "cannot be decoded"})
	}
	for i, s := range raw.Servers {
		srv := &cfg.Servers[i]
		if srv.Pool == "" {
			srv.Pool = DefaultPool
		}
		if s.ControlPlane != nil {
			srv.ControlPlane = *s.ControlPlane
		} else {
			srv.ControlPlane = i < defaultControlPlaneServers
		}
	}
	if cfg.Git.URL == "" {
		cfg.Git.URL = DefaultGitURL
	}
	if cfg.Git.Revision == "" {
		cfg.Git.Revision = d.GitRevision
	}
	if cfg.Evidence.RetentionDays == 0 {
		cfg.Evidence.RetentionDays = DefaultEvidenceRetention
	}
	if cfg.Secrets.MaxAgeDays == 0 {
		cfg.Secrets.MaxAgeDays = DefaultSecretsMaxAgeDays
	}
	if cfg.Profile == "" {
		cfg.Profile = DefaultProfile
	}
	return &cfg, nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func join(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}

func index(parent string, i int) string { return fmt.Sprintf("%s[%d]", parent, i) }
