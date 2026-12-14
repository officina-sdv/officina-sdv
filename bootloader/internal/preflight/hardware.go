// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// Limits that are the same on every profile. The profile's minimums come
// from its effective values (Options.Profile); the deployer keeps none.
const (
	gib            = int64(1) << 30
	minNICMbps     = 10000
	minKernelMajor = 5
	minKernelMinor = 14
	nvmeTransport  = "nvme"
)

// supportedOS lists the supported distributions by os-release ID and the
// accepted VERSION_ID (exact, or the major version followed by a dot).
var supportedOS = []struct {
	id, version, name string
}{
	{"ubuntu", "24.04", "Ubuntu 24.04 LTS"},
	{"rhel", "9", "RHEL 9"},
	{"rocky", "9", "Rocky Linux 9"},
}

func checkOS(servers []server) *check {
	c := newCheck(NameOS)
	var seen []string
	for _, s := range servers {
		id, version := s.facts.osRelease["ID"], s.facts.osRelease["VERSION_ID"]
		if !osSupported(id, version) {
			names := make([]string, 0, len(supportedOS))
			for _, o := range supportedOS {
				names = append(names, o.name)
			}
			c.fail(s.cfg.Hostname, fmt.Sprintf("operating system %s %s is not supported; use %s", id, version, strings.Join(names, ", ")))
		}
		if !kernelSupported(s.facts.kernel) {
			c.fail(s.cfg.Hostname, fmt.Sprintf("kernel %s is older than %d.%d", s.facts.kernel, minKernelMajor, minKernelMinor))
		}
		seen = append(seen, s.cfg.Hostname+"="+id+" "+version+" "+s.facts.kernel)
	}
	c.details["servers"] = seen
	return c
}

func osSupported(id, version string) bool {
	for _, o := range supportedOS {
		if id == o.id && (version == o.version || strings.HasPrefix(version, o.version+".")) {
			return true
		}
	}
	return false
}

func kernelSupported(k string) bool {
	parts := strings.SplitN(k, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(strings.TrimRightFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if err != nil {
		return false
	}
	return major > minKernelMajor || (major == minKernelMajor && minor >= minKernelMinor)
}

// limit reports a finding as the profile's limit says: a warning, an apply
// blocker, or nothing.
func (c *check) limit(mode, server, msg string) {
	switch mode {
	case config.LimitBlock:
		c.fail(server, msg)
	case config.LimitWarn:
		c.warn(server, msg)
	}
}

// gibString shows a size in GiB with one decimal, as the kernel's total is
// rarely a whole number.
func gibString(n int64) string {
	return strconv.FormatFloat(float64(n)/float64(gib), 'f', 1, 64) + " GiB"
}

func checkHardware(servers []server, p *config.Profile) *check {
	c := newCheck(NameHardware)
	min := p.Preflight
	tag := " (profile " + p.Name + ")"
	type summary struct {
		Server    string `json:"server"`
		Cores     int    `json:"cores"`
		MemoryGiB int64  `json:"memoryGiB"`
		NICMbps   int    `json:"nicMbps"`
	}
	var sum []summary
	for _, s := range servers {
		f := s.facts
		host := s.cfg.Hostname
		sum = append(sum, summary{Server: host, Cores: f.cores, MemoryGiB: f.memBytes / gib, NICMbps: f.speedMbps})
		if f.cores < min.Cores {
			c.fail(host, fmt.Sprintf("%d CPU cores, at least %d are required%s", f.cores, min.Cores, tag))
		}
		if f.memBytes < int64(min.MinMemoryGiB)*gib {
			c.fail(host, fmt.Sprintf("%s memory, at least %d GiB are required%s", gibString(f.memBytes), min.MinMemoryGiB, tag))
		}
		if min.LinkBelow10GbE != config.LimitIgnore {
			switch {
			case f.nic == "":
				c.limit(min.LinkBelow10GbE, host, "the network interface of address "+s.cfg.Address+" was not found; its speed is unknown"+tag)
			case f.speedMbps < minNICMbps:
				c.limit(min.LinkBelow10GbE, host, fmt.Sprintf("network interface %s runs at %d Mb/s, below 10 GbE%s", f.nic, f.speedMbps, tag))
			}
		}
		for _, label := range []string{labelData, labelCeph} {
			disk, _ := findPartition(f.devices, label)
			if disk == nil {
				continue // reported by preflight.partitions
			}
			if tran := deref(disk.Tran); tran != nvmeTransport {
				if tran == "" {
					tran = "unknown"
				}
				c.limit(min.NonNVMe, host, fmt.Sprintf("partition %s is on disk %s with transport %s, not NVMe%s", label, disk.Name, tran, tag))
			}
		}
	}
	c.details["servers"] = sum
	c.details["profile"] = p.Name
	c.details["minimums"] = min
	return c
}
