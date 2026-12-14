// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"fmt"
	"slices"
	"time"
)

// Clock offset limits between servers.
const (
	ClockWarnOffset  = time.Second
	ClockBlockOffset = 5 * time.Second
)

// checkClock compares the server clocks with each other. Each server's offset
// is measured against the deployer clock; the reference is the median of the
// servers, so a single server that is off is the one named.
func checkClock(servers []server) *check {
	c := newCheck(NameClock)
	var offsets []time.Duration
	for _, s := range servers {
		if s.facts.offsetSet {
			offsets = append(offsets, s.facts.offset)
		} else {
			c.fail(s.cfg.Hostname, "the clock could not be read")
		}
	}
	if len(offsets) == 0 {
		return c
	}
	sorted := slices.Clone(offsets)
	slices.Sort(sorted)
	median := sorted[len(sorted)/2]
	var maxOffset time.Duration
	type measured struct {
		Server   string `json:"server"`
		OffsetMs int64  `json:"offsetMs"`
	}
	var all []measured
	for _, s := range servers {
		if !s.facts.offsetSet {
			continue
		}
		d := s.facts.offset - median
		if d < 0 {
			d = -d
		}
		maxOffset = max(maxOffset, d)
		all = append(all, measured{Server: s.cfg.Hostname, OffsetMs: d.Milliseconds()})
		msg := fmt.Sprintf("clock is %.1f s off the other servers", d.Seconds())
		switch {
		case d > ClockBlockOffset:
			c.fail(s.cfg.Hostname, msg+fmt.Sprintf(" (more than %.0f s)", ClockBlockOffset.Seconds()))
		case d > ClockWarnOffset:
			c.warn(s.cfg.Hostname, msg+fmt.Sprintf(" (more than %.0f s)", ClockWarnOffset.Seconds()))
		}
	}
	c.details["maxOffsetMs"] = maxOffset.Milliseconds()
	c.details["servers"] = all
	return c
}

// checkTimeSync requires a running, synchronised time service on every server.
func checkTimeSync(servers []server) *check {
	c := newCheck(NameTimeSync)
	var synced []string
	for _, s := range servers {
		if s.facts.ntp == "yes" {
			synced = append(synced, s.cfg.Hostname)
			continue
		}
		c.fail(s.cfg.Hostname, "time synchronisation is not running or not synchronised")
	}
	c.details["synchronised"] = synced
	return c
}
