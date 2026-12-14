// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// facts are the values read from one server. A zero value means the fact
// could not be read; the check that needs it reports so.
type facts struct {
	osRelease map[string]string
	kernel    string
	cores     int
	memBytes  int64
	devices   []blockDevice
	nic       string
	speedMbps int
	ntp       string
	// offset is the server clock minus the deployer clock.
	offset    time.Duration
	offsetSet bool
	errs      []string
}

// blockDevice is one entry of `lsblk -J`.
type blockDevice struct {
	Name       string        `json:"name"`
	Size       int64         `json:"size"`
	Type       string        `json:"type"`
	Tran       *string       `json:"tran"`
	FSType     *string       `json:"fstype"`
	PartLabel  *string       `json:"partlabel"`
	MountPoint *string       `json:"mountpoint"`
	Children   []blockDevice `json:"children"`
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Read-only commands of the preflight. None of them changes a file, a package
// or a service.
const (
	cmdOSRelease = "cat /etc/os-release"
	cmdKernel    = "uname -r"
	cmdCores     = "nproc"
	cmdMeminfo   = "cat /proc/meminfo"
	cmdLsblk     = "lsblk -J -b -o NAME,SIZE,TYPE,TRAN,FSTYPE,PARTLABEL,MOUNTPOINT"
	cmdAddresses = "ip -j addr show"
	cmdNTP       = "timedatectl show -p NTPSynchronized --value"
	cmdDate      = "date +%s.%N"
)

type reader struct {
	ctx  context.Context
	t    remote.Transport
	host string
	f    *facts
}

// run returns the standard output of a successful command, or "" after noting
// the failure.
func (r *reader) run(cmd string) (string, error) {
	res, err := r.t.Run(r.ctx, r.host, cmd, nil)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		r.f.errs = append(r.f.errs, fmt.Sprintf("%q exited %d", cmd, res.ExitCode))
		return "", nil
	}
	return string(res.Stdout), nil
}

// gather reads every fact of the server at host. The error is returned only
// when the server cannot be reached.
func gather(ctx context.Context, t remote.Transport, host string, now func() time.Time) (*facts, error) {
	f := &facts{}
	r := &reader{ctx: ctx, t: t, host: host, f: f}

	out, err := r.run(cmdOSRelease)
	if err != nil {
		return nil, err
	}
	f.osRelease = parseOSRelease(out)

	steps := []func() error{
		func() error {
			out, err := r.run(cmdKernel)
			f.kernel = strings.TrimSpace(out)
			return err
		},
		func() error {
			out, err := r.run(cmdCores)
			f.cores, _ = strconv.Atoi(strings.TrimSpace(out))
			return err
		},
		func() error {
			out, err := r.run(cmdMeminfo)
			f.memBytes = parseMemTotal(out)
			return err
		},
		func() error {
			out, err := r.run(cmdLsblk)
			if out != "" {
				var doc struct {
					BlockDevices []blockDevice `json:"blockdevices"`
				}
				if jerr := json.Unmarshal([]byte(out), &doc); jerr != nil {
					f.errs = append(f.errs, "lsblk output cannot be parsed")
				}
				f.devices = doc.BlockDevices
			}
			return err
		},
		func() error {
			out, err := r.run(cmdAddresses)
			f.nic = interfaceOf(out, host)
			if err != nil || f.nic == "" {
				return err
			}
			out, err = r.run("cat /sys/class/net/" + f.nic + "/speed")
			f.speedMbps, _ = strconv.Atoi(strings.TrimSpace(out))
			return err
		},
		func() error {
			out, err := r.run(cmdNTP)
			f.ntp = strings.TrimSpace(out)
			return err
		},
		func() error {
			before := now()
			out, err := r.run(cmdDate)
			after := now()
			if remoteTime, ok := parseEpoch(strings.TrimSpace(out)); ok {
				mid := before.Add(after.Sub(before) / 2)
				f.offset = remoteTime.Sub(mid)
				f.offsetSet = true
			}
			return err
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func parseOSRelease(s string) map[string]string {
	out := map[string]string{}
	for line := range strings.Lines(s) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		out[k] = strings.Trim(v, `"'`)
	}
	return out
}

func parseMemTotal(s string) int64 {
	for line := range strings.Lines(s) {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			n, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0
			}
			return n * 1024
		}
	}
	return 0
}

// ifNameRe keeps an interface name safe to use in a command line.
var ifNameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,15}$`)

// interfaceOf returns the interface that holds addr in `ip -j addr show`.
func interfaceOf(out, addr string) string {
	var ifaces []struct {
		IfName   string `json:"ifname"`
		AddrInfo []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(out), &ifaces) != nil {
		return ""
	}
	for _, i := range ifaces {
		if !ifNameRe.MatchString(i.IfName) {
			continue
		}
		for _, a := range i.AddrInfo {
			if a.Local == addr {
				return i.IfName
			}
		}
	}
	return ""
}

func parseEpoch(s string) (time.Time, bool) {
	sec, frac, _ := strings.Cut(s, ".")
	secs, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	var nanos int64
	if frac != "" {
		frac = (frac + "000000000")[:9]
		if nanos, err = strconv.ParseInt(frac, 10, 64); err != nil {
			return time.Time{}, false
		}
	}
	return time.Unix(secs, nanos).UTC(), true
}
