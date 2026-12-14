// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package labkit

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// configMount is where the deployer container sees the lab configuration
// directory.
const configMount = "/etc/officina"

// LabConfig is the part of the deployer's lab configuration the checks read.
type LabConfig struct {
	Lab struct {
		Name    string `json:"name"`
		DNSZone string `json:"dnsZone"`
	} `json:"lab"`
	Ingress struct {
		Address string `json:"address"`
	} `json:"ingress"`
	Servers []struct {
		Hostname string `json:"hostname"`
		Address  string `json:"address"`
	} `json:"servers"`
	CertificateAuthority struct {
		Certificate string `json:"certificate"`
	} `json:"certificateAuthority"`
	Access struct {
		KnownHosts string `json:"knownHosts"`
	} `json:"access"`
	Git struct {
		Revision string `json:"revision"`
	} `json:"git"`
	Evidence struct {
		RetentionDays int `json:"retentionDays"`
	} `json:"evidence"`
	Conformance struct {
		Enabled bool `json:"enabled"`
	} `json:"conformance"`

	dir string
}

// RequireTestLab refuses a lab without conformance.enabled: the runner's
// test-lab tools (Helm, Argo CD sync, test pods, fault points) change a lab
// only where the conformance scenarios are meant to run.
func RequireTestLab(env *checks.Env) error {
	c, err := LoadLabConfig(env)
	if err != nil {
		return err
	}
	if !c.Conformance.Enabled {
		return fmt.Errorf("lab %s: %w", c.Lab.Name, ErrNeedsConformance)
	}
	return nil
}

// LoadLabConfig reads the lab configuration of a run.
func LoadLabConfig(env *checks.Env) (*LabConfig, error) {
	if env.Lab.ConfigPath == "" {
		return nil, checks.Unreachable("lab configuration", errors.New("no lab configuration for this run"))
	}
	data, err := os.ReadFile(env.Lab.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("lab configuration: %w", err)
	}
	var c LabConfig
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("lab configuration: %w", err)
	}
	c.dir = filepath.Dir(env.Lab.ConfigPath)
	return &c, nil
}

// Path maps a path of the configuration, as the deployer container sees it,
// to this host: paths below /etc/officina are read from the configuration
// directory.
func (c *LabConfig) Path(p string) string {
	if rel, ok := strings.CutPrefix(p, configMount+"/"); ok && c.dir != "" {
		return filepath.Join(c.dir, rel)
	}
	return p
}

// ServerAddresses returns the server addresses.
func (c *LabConfig) ServerAddresses() []string {
	out := make([]string, 0, len(c.Servers))
	for _, s := range c.Servers {
		out = append(out, s.Address)
	}
	return out
}

// RetentionDays returns evidence.retentionDays with its default.
func (c *LabConfig) RetentionDays() int {
	if c.Evidence.RetentionDays > 0 {
		return c.Evidence.RetentionDays
	}
	return 1095
}

// CAPool reads the configured CA certificate into a pool.
func (c *LabConfig) CAPool() (*x509.CertPool, error) {
	data, err := os.ReadFile(c.Path(c.CertificateAuthority.Certificate))
	if err != nil {
		return nil, fmt.Errorf("configured CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("configured CA: no certificate")
	}
	return pool, nil
}
