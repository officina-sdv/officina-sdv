// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package remotetest provides a recording fake of remote.Transport for tests.
// It answers commands from scripted responses and classifies every command
// that would create, change or remove a file or a package on a server as a
// write, so that tests can assert that a step is read-only.
package remotetest

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// ErrUnreachable is returned for a host marked unreachable.
var ErrUnreachable = errors.New("remotetest: host unreachable")

// Call is one recorded command.
type Call struct {
	Host  string
	Cmd   string
	Stdin []byte
}

// Response answers every command on Host ("" for any host) that matches Match.
type Response struct {
	Host   string
	Match  *regexp.Regexp
	Result remote.Result
	Err    error
}

// Fake is a scripted, recording remote.Transport. The zero value answers
// every command with exit status 0 and no output.
type Fake struct {
	mu          sync.Mutex
	responses   []Response
	unreachable map[string]bool
	calls       []Call
}

var _ remote.Transport = (*Fake)(nil)

// On adds a response for the commands on host that match the regular
// expression pattern. Later responses take precedence over earlier ones.
func (f *Fake) On(host, pattern string, r remote.Result) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.responses = append(f.responses, Response{Host: host, Match: regexp.MustCompile(pattern), Result: r})
	return f
}

// OnStdout is On with a successful result whose standard output is stdout.
func (f *Fake) OnStdout(host, pattern, stdout string) *Fake {
	return f.On(host, pattern, remote.Result{Stdout: []byte(stdout)})
}

// Unreachable makes every command on host fail with ErrUnreachable.
func (f *Fake) Unreachable(host string) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unreachable == nil {
		f.unreachable = map[string]bool{}
	}
	f.unreachable[host] = true
	return f
}

// Run implements remote.Transport.
func (f *Fake) Run(ctx context.Context, host, cmd string, stdin []byte) (remote.Result, error) {
	if err := ctx.Err(); err != nil {
		return remote.Result{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, Call{Host: host, Cmd: cmd, Stdin: append([]byte(nil), stdin...)})
	if f.unreachable[host] {
		return remote.Result{}, fmt.Errorf("%s: %w", host, ErrUnreachable)
	}
	for i := len(f.responses) - 1; i >= 0; i-- {
		r := f.responses[i]
		if (r.Host == "" || r.Host == host) && r.Match.MatchString(cmd) {
			return r.Result, r.Err
		}
	}
	return remote.Result{}, nil
}

// Calls returns every recorded command in order.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.calls...)
}

// Writes returns the recorded commands that IsWrite classifies as writes.
func (f *Fake) Writes() []Call {
	var out []Call
	for _, c := range f.Calls() {
		if IsWrite(c.Cmd) {
			out = append(out, c)
		}
	}
	return out
}

// Commands that create, change or remove files, packages or system state.
var writePatterns = []*regexp.Regexp{
	// Output redirection to anything but /dev/null or a file descriptor.
	regexp.MustCompile(`(^|[^0-9&<>])>>?\s*[^&\s/]`),
	regexp.MustCompile(`(^|[^0-9&<>])>>?\s*/(?:[^d]|d[^e]|de[^v]|dev[^/]|dev/[^n])`),
	regexp.MustCompile(`(^|[\s;&|(])(tee|rm|rmdir|mv|cp|mkdir|touch|chmod|chown|chgrp|ln|install|dd|truncate|shred|mkfs(\.\w+)?|mount|umount|wipefs|parted|sgdisk|useradd|usermod|userdel|groupadd|crontab)(\s|$)`),
	regexp.MustCompile(`(^|[\s;&|(])sed\s+(-[a-zA-Z]*i|--in-place)`),
	regexp.MustCompile(`(^|[\s;&|(])(apt|apt-get|dnf|yum|zypper|pip3?)\s+(install|remove|purge|upgrade|update|autoremove|erase|reinstall)`),
	regexp.MustCompile(`(^|[\s;&|(])rpm\s+-[a-zA-Z]*[iUeF]`),
	regexp.MustCompile(`(^|[\s;&|(])dpkg\s+(-[a-zA-Z]*[irP]|--install|--remove|--purge|--configure)`),
	regexp.MustCompile(`(^|[\s;&|(])systemctl\s+(start|stop|restart|reload|enable|disable|mask|unmask|daemon-reload|kill|set-property)`),
	regexp.MustCompile(`(^|[\s;&|(])(sysctl\s+(-w|--write|-p)|timedatectl\s+set-|hostnamectl\s+set-|chronyc\s+(makestep|settime))`),
	regexp.MustCompile(`(^|[\s;&|(])(ctr|crictl)\s+(\S+\s+)?(pull|import|rm|rmi|run|create)\b`),
}

// IsWrite reports whether cmd would create, change or remove a file, a
// package or system state on a server. The classification is conservative:
// tests must keep read-only steps to plain reads (cat, stat, ls, test,
// findmnt, lsblk, uname, nproc, df, getent, chronyc tracking, systemctl
// is-active, sha256sum, crictl images and similar).
func IsWrite(cmd string) bool {
	for _, p := range writePatterns {
		if p.MatchString(cmd) {
			return true
		}
	}
	return strings.Contains(cmd, "openssl req") && strings.Contains(cmd, "-out ")
}
