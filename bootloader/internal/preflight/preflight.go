// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// Verdicts of a preflight result.
const (
	Pass = "pass"
	Warn = "warn"
	Fail = "fail"
)

// ExitBlocked is the exit status of a plan with apply blockers.
const ExitBlocked = 3

// Names of the preflight results, in the order they are reported.
const (
	NameReachability = "preflight.reachability"
	NameOS           = "preflight.os"
	NameHardware     = "preflight.hardware"
	NamePartitions   = "preflight.partitions"
	NameDNS          = "preflight.dns"
	NameCA           = "preflight.ca"
	NameClock        = "preflight.clock"
	NameTimeSync     = "preflight.timesync"
	NameSecretFiles  = "preflight.secret-files"
	NameCAChanged    = "ca.changed"
)

// Resolver looks up host names. *net.Resolver satisfies it.
type Resolver interface {
	LookupHost(ctx context.Context, name string) ([]string, error)
}

// Options are the inputs of one preflight run.
type Options struct {
	Config *config.Config
	// Profile is the effective profile of the configuration: its server
	// minimums are the only source of the hardware and partition limits.
	Profile *config.Profile
	// Transport reaches the servers. The preflight only reads through it;
	// a lab on an existing cluster has none.
	Transport remote.Transport
	// Cluster is the existing cluster of a lab with existingCluster, reached
	// with the run's own certificate; nil otherwise.
	Cluster kubernetes.Interface
	// KubernetesMinor is the locked Kubernetes minor version ("1.36"),
	// checked on an existing cluster.
	KubernetesMinor string
	// Kube is the cluster of an installed lab, or nil on a fresh lab.
	Kube kubernetes.Interface
	// Resolver resolves the lab's host names; nil uses the system resolver.
	Resolver Resolver
	// Now is the deployer's clock; nil uses time.Now.
	Now func() time.Time
	// FileRoot is the root below which the configured files are read ("/" in
	// the deployer container).
	FileRoot string
	// StateDir is the deployer's state volume.
	StateDir string
}

// Result is one named preflight result. Details hold measured values and
// never secret content.
type Result struct {
	Name    string         `json:"name"`
	Verdict string         `json:"verdict"`
	Details map[string]any `json:"details,omitempty"`
}

// Warning is reported but does not change the exit status.
type Warning struct {
	Name    string `json:"name"`
	Message string `json:"message"`
}

// Blocker stops apply; plan exits 3.
type Blocker struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// Report is the outcome of a preflight run.
type Report struct {
	Results       []Result  `json:"preflight"`
	Warnings      []Warning `json:"warnings"`
	ApplyBlockers []Blocker `json:"applyBlockers"`
}

// ExitCode is 3 when the report holds an apply blocker, 0 otherwise.
func (r *Report) ExitCode() int {
	if len(r.ApplyBlockers) > 0 {
		return ExitBlocked
	}
	return 0
}

// finding is one problem of a check, attributed to a server when it has one.
type finding struct {
	Server  string `json:"server,omitempty"`
	Message string `json:"message"`
}

// check collects the findings of one result.
type check struct {
	name     string
	failures []finding
	warnings []finding
	details  map[string]any
}

func newCheck(name string) *check { return &check{name: name, details: map[string]any{}} }

func (c *check) fail(server, msg string) { c.failures = append(c.failures, finding{server, msg}) }
func (c *check) warn(server, msg string) { c.warnings = append(c.warnings, finding{server, msg}) }

func (c *check) addTo(rep *Report) {
	verdict := Pass
	switch {
	case len(c.failures) > 0:
		verdict = Fail
	case len(c.warnings) > 0:
		verdict = Warn
	}
	d := c.details
	if len(c.failures) > 0 {
		d["failures"] = c.failures
	}
	if len(c.warnings) > 0 {
		d["warnings"] = c.warnings
	}
	if len(d) == 0 {
		d = nil
	}
	rep.Results = append(rep.Results, Result{Name: c.name, Verdict: verdict, Details: d})
	if len(c.failures) > 0 {
		rep.ApplyBlockers = append(rep.ApplyBlockers, Blocker{Name: c.name, Reason: joinFindings(c.failures)})
	}
	if len(c.warnings) > 0 {
		rep.Warnings = append(rep.Warnings, Warning{Name: c.name, Message: joinFindings(c.warnings)})
	}
}

func joinFindings(fs []finding) string {
	parts := make([]string, 0, len(fs))
	for _, f := range fs {
		if f.Server != "" {
			parts = append(parts, f.Server+": "+f.Message)
		} else {
			parts = append(parts, f.Message)
		}
	}
	return strings.Join(parts, "; ")
}

// server is one reachable lab server and the facts read from it.
type server struct {
	cfg   config.Server
	facts *facts
}

// Run reads every fact the plan needs, without writing anything on a server
// or in the cluster, and reports the results, warnings and apply blockers.
// The returned error is for programming errors only; every lab problem is a
// result.
func Run(ctx context.Context, o Options) (*Report, error) {
	if o.Config == nil || (o.Transport == nil && o.Config.ExistingCluster == nil) {
		return nil, errors.New("preflight: configuration and transport are required")
	}
	if o.Profile == nil || o.Profile.Name != o.Config.Profile {
		return nil, errors.New("preflight: the effective profile of the configuration is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.FileRoot == "" {
		o.FileRoot = "/"
	}
	rep := &Report{Results: []Result{}, Warnings: []Warning{}, ApplyBlockers: []Blocker{}}
	existing := o.Config.ExistingCluster != nil

	var servers []server
	if existing {
		// No node check: there are no servers to reach.
		checkExistingCluster(ctx, o.Cluster, o.KubernetesMinor).addTo(rep)
	} else {
		reach := newCheck(NameReachability)
		for _, s := range o.Config.Servers {
			f, err := gather(ctx, o.Transport, s.Address, o.Now)
			if err != nil {
				reach.fail(s.Hostname, "not reachable at "+s.Address+": "+err.Error())
				continue
			}
			servers = append(servers, server{cfg: s, facts: f})
		}
		reach.details["reachable"] = len(servers)
		reach.details["servers"] = len(o.Config.Servers)
		reach.addTo(rep)

		checkOS(servers).addTo(rep)
		checkHardware(servers, o.Profile).addTo(rep)
		checkPartitions(servers, o.Profile).addTo(rep)
	}
	checkDNS(ctx, o.Resolver, o.Config).addTo(rep)
	ca, changed := checkCA(ctx, o)
	ca.addTo(rep)
	if changed {
		rep.ApplyBlockers = append(rep.ApplyBlockers, Blocker{Name: NameCAChanged, Reason: CAChangedMessage})
	}
	switch reason, err := checkConformanceSwitch(ctx, o); {
	case err != nil:
		rep.ApplyBlockers = append(rep.ApplyBlockers, Blocker{Name: NameConformanceChanged,
			Reason: "conformance.enabled: the value the lab was installed with cannot be read from ConfigMap " +
				LabConformanceNamespace + "/" + LabConformanceName + ": " + err.Error()})
	case reason != "":
		rep.ApplyBlockers = append(rep.ApplyBlockers, Blocker{Name: NameConformanceChanged, Reason: reason})
	}
	switch reason, err := checkProfileSwitch(ctx, o); {
	case err != nil:
		rep.ApplyBlockers = append(rep.ApplyBlockers, Blocker{Name: NameProfileChanged,
			Reason: "profile: the value the lab was installed with cannot be read from ConfigMap " +
				LabProfileNamespace + "/" + LabProfileName + ": " + err.Error()})
	case reason != "":
		rep.ApplyBlockers = append(rep.ApplyBlockers, Blocker{Name: NameProfileChanged, Reason: reason})
	}
	if !existing {
		checkClock(servers).addTo(rep)
		checkTimeSync(servers).addTo(rep)
	}
	checkSecretFiles(o).addTo(rep)

	hw, err := HandoverWarnings(o.StateDir)
	if err != nil {
		return nil, err
	}
	rep.Warnings = append(rep.Warnings, hw...)
	return rep, nil
}

func checkSecretFiles(o Options) *check {
	c := newCheck(NameSecretFiles)
	rep, err := config.CheckSecretFiles(o.Config, o.FileRoot)
	if err != nil {
		var ve *config.ValidationError
		if errors.As(err, &ve) {
			for _, fe := range ve.Errors {
				c.fail("", fe.String())
			}
		} else {
			c.fail("", "secret files cannot be checked")
		}
		return c
	}
	files := make([]string, 0, len(rep.Files))
	for _, f := range rep.Files {
		files = append(files, f.Field+"="+f.Path)
	}
	sort.Strings(files)
	c.details["files"] = files
	c.details["caPublicKeySha256"] = rep.CAPublicKeySHA256
	return c
}
