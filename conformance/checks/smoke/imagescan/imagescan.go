// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package imagescan is the smoke check smoke.image-scan: the lab registry
// scans on push and daily, every mirrored image has a recent scan without an
// unexcepted critical finding, and the integration project refuses to serve
// vulnerable artefacts.
package imagescan

import (
	"context"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the check.
const Name = "smoke.image-scan"

// Check is the registration of smoke.image-scan.
var Check = checks.Check{Name: Name, Suite: checks.SuiteSmoke, Run: run}

// MaxScanAge is the oldest a mirrored image's last scan may be.
const MaxScanAge = 26 * time.Hour

// Projects are the registry projects that must scan on push.
var Projects = []string{"officina-mirror", "officina-integration"}

// Project is the scan configuration of a registry project.
type Project struct {
	Name              string `json:"name"`
	ScanOnPush        bool   `json:"scanOnPush"`
	PreventVulnerable bool   `json:"preventVulnerable"`
	Severity          string `json:"severity"`
}

// Artefact is a mirrored image with its last scan.
type Artefact struct {
	Repository string
	Digest     string
	LastScan   time.Time
	Critical   []string
	// NoLabPlatform marks a multi-platform index without a linux/amd64
	// image, whose scan is the one that counts.
	NoLabPlatform bool
}

// Image is the result of one mirrored image.
type Image struct {
	Digest   string   `json:"digest"`
	LastScan string   `json:"lastScan"`
	Critical []string `json:"critical"`
	Excepted []string `json:"excepted"`
}

// Source reads the registry.
type Source interface {
	Project(ctx context.Context, name string) (Project, error)
	// Schedule returns the scan-all schedule type (for example "Daily") and cron.
	Schedule(ctx context.Context) (kind, cron string, err error)
	MirroredArtefacts(ctx context.Context) ([]Artefact, error)
}

// Input holds what the registry is compared with.
type Input struct {
	Exceptions *labkit.VulnerabilityExceptions
	Lock       *labkit.Lock
	Now        time.Time
}

var newSource = func(env *checks.Env) (Source, error) {
	h, err := labkit.NewHarbor(env)
	if err != nil {
		return nil, err
	}
	return HarborSource{H: h}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	exc, err := labkit.LoadVulnerabilityExceptions(env.RepoRoot)
	if err != nil {
		return checks.Report{}, err
	}
	lock, err := labkit.LoadLock(env.RepoRoot)
	if err != nil {
		return checks.Report{}, err
	}
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, Input{Exceptions: exc, Lock: lock, Now: time.Now()})
}

// daily reports whether a schedule runs once a day.
func daily(kind, cron string) bool {
	if strings.EqualFold(kind, "Daily") {
		return true
	}
	f := strings.Fields(cron)
	// Harbor cron has six fields: second minute hour day month weekday.
	return len(f) == 6 && !strings.ContainsAny(f[0]+f[1]+f[2], "*/,-") && f[3] == "*" && f[4] == "*" && f[5] == "*"
}

// Evaluate checks the projects, the schedule and every mirrored image.
func Evaluate(ctx context.Context, src Source, in Input) (checks.Report, error) {
	var p labkit.Problems
	projects := []Project{}
	for _, name := range Projects {
		pr, err := src.Project(ctx, name)
		if err != nil {
			return checks.Report{}, err
		}
		if !pr.ScanOnPush {
			p.Addf("project %s does not scan on push", name)
		}
		if name == "officina-integration" && !pr.PreventVulnerable {
			p.Addf("project officina-integration does not prevent pulls of vulnerable artefacts")
		}
		projects = append(projects, pr)
	}
	kind, cron, err := src.Schedule(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	if !daily(kind, cron) {
		p.Addf("the scan-all schedule is %q %q, want daily", kind, cron)
	}
	for _, v := range in.Exceptions.Expired(in.Now) {
		p.Addf("vulnerability exception %s has expired", v)
	}
	arts, err := src.MirroredArtefacts(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	images := []Image{}
	for _, a := range arts {
		img := Image{Digest: a.Digest, Critical: append([]string{}, a.Critical...), Excepted: []string{}}
		if a.NoLabPlatform {
			p.Addf("%s@%s is a multi-platform index without a linux/amd64 image", a.Repository, a.Digest)
			images = append(images, img)
			continue
		}
		if a.LastScan.IsZero() {
			p.Addf("%s@%s has no scan report", a.Repository, a.Digest)
		} else {
			img.LastScan = a.LastScan.UTC().Format(time.RFC3339)
			if in.Now.Sub(a.LastScan) > MaxScanAge {
				p.Addf("%s@%s was last scanned %s ago, want at most %s", a.Repository, a.Digest, in.Now.Sub(a.LastScan).Round(time.Minute), MaxScanAge)
			}
		}
		component := ""
		if e := in.Lock.ImageByDigest(a.Digest); e != nil {
			component = e.Name
		}
		for _, v := range a.Critical {
			if component != "" && in.Exceptions.Covers(v, component, in.Now) {
				img.Excepted = append(img.Excepted, v)
				continue
			}
			p.Addf("%s@%s has the critical finding %s without an exception", a.Repository, a.Digest, v)
		}
		images = append(images, img)
	}
	sort.Slice(images, func(i, j int) bool { return images[i].Digest < images[j].Digest })
	return p.Report(map[string]any{"projects": projects, "schedule": strings.TrimSpace(kind + " " + cron), "images": images}), nil
}

// HarborSource reads the lab registry's API.
type HarborSource struct {
	H *labkit.Harbor
}

// Project reads a project's scan settings.
func (s HarborSource) Project(ctx context.Context, name string) (Project, error) {
	var pr struct {
		Metadata map[string]string `json:"metadata"`
	}
	if err := s.H.Get(ctx, "/projects/"+url.PathEscape(name), &pr); err != nil {
		return Project{}, err
	}
	return Project{Name: name, ScanOnPush: pr.Metadata["auto_scan"] == "true", PreventVulnerable: pr.Metadata["prevent_vul"] == "true", Severity: pr.Metadata["severity"]}, nil
}

// Schedule reads the scan-all schedule.
func (s HarborSource) Schedule(ctx context.Context) (string, string, error) {
	var sch struct {
		Schedule struct {
			Type string `json:"type"`
			Cron string `json:"cron"`
		} `json:"schedule"`
	}
	if err := s.H.Get(ctx, "/system/scanAll/schedule", &sch); err != nil {
		return "", "", err
	}
	return sch.Schedule.Type, sch.Schedule.Cron, nil
}

const reportMIME = "application/vnd.security.vulnerability.report; version=1.1"

// labOS and labArch are the lab servers' platform.
const (
	labOS   = "linux"
	labArch = "amd64"
)

// MirroredArtefacts lists every artefact of officina-mirror with its last
// scan and its critical findings.
func (s HarborSource) MirroredArtefacts(ctx context.Context) ([]Artefact, error) {
	var out []Artefact
	for page := 1; ; page++ {
		var repos []struct {
			Name string `json:"name"`
		}
		if err := s.H.Get(ctx, "/projects/officina-mirror/repositories?page_size=100&page="+strconv.Itoa(page), &repos); err != nil {
			return nil, err
		}
		for _, r := range repos {
			repo := strings.TrimPrefix(r.Name, "officina-mirror/")
			var arts []struct {
				Digest       string `json:"digest"`
				ScanOverview map[string]struct {
					EndTime string `json:"end_time"`
				} `json:"scan_overview"`
				References []struct {
					ChildDigest string `json:"child_digest"`
					Platform    struct {
						OS           string `json:"os"`
						Architecture string `json:"architecture"`
					} `json:"platform"`
				} `json:"references"`
			}
			if err := s.H.Get(ctx, labkit.ArtefactsPath("officina-mirror", repo, "")+"?page_size=100&with_scan_overview=true", &arts); err != nil {
				return nil, err
			}
			for _, a := range arts {
				art := Artefact{Repository: repo, Digest: a.Digest}
				// For a multi-platform index the scan that counts is the
				// one of its linux/amd64 image, as for the promotion gate;
				// Harbor's report of the index is the worst of its
				// children.
				scanned := a.Digest
				if len(a.References) > 0 {
					scanned = ""
					for _, r := range a.References {
						if r.Platform.OS == labOS && r.Platform.Architecture == labArch {
							scanned = r.ChildDigest
						}
					}
					if scanned == "" {
						art.NoLabPlatform = true
						out = append(out, art)
						continue
					}
					var child struct {
						ScanOverview map[string]struct {
							EndTime string `json:"end_time"`
						} `json:"scan_overview"`
					}
					if err := s.H.Get(ctx, labkit.ArtefactsPath("officina-mirror", repo, scanned)+"?with_scan_overview=true", &child); err != nil {
						return nil, err
					}
					a.ScanOverview = child.ScanOverview
				}
				if ov, ok := a.ScanOverview[reportMIME]; ok {
					art.LastScan, _ = time.Parse(time.RFC3339, ov.EndTime)
				}
				var report map[string]struct {
					Vulnerabilities []struct {
						ID       string `json:"id"`
						Severity string `json:"severity"`
					} `json:"vulnerabilities"`
				}
				if err := s.H.Get(ctx, labkit.ArtefactsPath("officina-mirror", repo, scanned)+"/additions/vulnerabilities", &report); err != nil {
					return nil, err
				}
				for _, v := range report[reportMIME].Vulnerabilities {
					if strings.EqualFold(v.Severity, "Critical") {
						art.Critical = append(art.Critical, v.ID)
					}
				}
				out = append(out, art)
			}
		}
		if len(repos) < 100 {
			return out, nil
		}
	}
}
