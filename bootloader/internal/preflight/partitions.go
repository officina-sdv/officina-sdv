// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"fmt"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// Partition layout of a lab server; the sizes are the profile's minimums.
const (
	labelData      = "officina-data"
	labelCeph      = "officina-ceph"
	dataMountPoint = "/var/lib/officina"
)

// findPartition returns the disk and the partition with the GPT label.
func findPartition(devs []blockDevice, label string) (disk, partition *blockDevice) {
	for i := range devs {
		d := &devs[i]
		for j := range d.Children {
			if deref(d.Children[j].PartLabel) == label {
				return d, &d.Children[j]
			}
		}
		if deref(d.PartLabel) == label {
			return d, d
		}
	}
	return nil, nil
}

// findMount returns the device mounted at path.
func findMount(devs []blockDevice, path string) *blockDevice {
	for i := range devs {
		d := &devs[i]
		if deref(d.MountPoint) == path {
			return d
		}
		if m := findMount(d.Children, path); m != nil {
			return m
		}
	}
	return nil
}

func sizeGiB(n int64) string { return fmt.Sprintf("%d GiB", n/gib) }

func checkPartitions(servers []server, p *config.Profile) *check {
	c := newCheck(NamePartitions)
	minOSPartition := int64(p.Preflight.OSPartitionGiB) * gib
	minData := int64(p.Preflight.OfficinaDataGiB) * gib
	minCeph := int64(p.Preflight.OfficinaCephGiB) * gib
	tag := " (profile " + p.Name + ")"
	for _, s := range servers {
		host := s.cfg.Hostname
		devs := s.facts.devices
		if len(devs) == 0 {
			c.fail(host, "block devices could not be read")
			continue
		}
		if root := findMount(devs, "/"); root == nil {
			c.fail(host, "no OS partition mounted at /")
		} else if root.Size < minOSPartition {
			c.fail(host, fmt.Sprintf("OS partition %s has %s, at least %s are required%s", root.Name, sizeGiB(root.Size), sizeGiB(minOSPartition), tag))
		}

		if _, data := findPartition(devs, labelData); data == nil {
			c.fail(host, "no partition with GPT label "+labelData)
		} else {
			if data.Size < minData {
				c.fail(host, fmt.Sprintf("partition %s has %s, at least %s are required%s", labelData, sizeGiB(data.Size), sizeGiB(minData), tag))
			}
			if mp := deref(data.MountPoint); mp != dataMountPoint {
				where := "not mounted"
				if mp != "" {
					where = "mounted at " + mp
				}
				c.fail(host, fmt.Sprintf("partition %s is %s; it must be mounted at %s", labelData, where, dataMountPoint))
			}
		}

		if _, ceph := findPartition(devs, labelCeph); ceph == nil {
			c.fail(host, "no partition with GPT label "+labelCeph)
		} else {
			if ceph.Size < minCeph {
				c.fail(host, fmt.Sprintf("partition %s has %s, at least %s are required%s", labelCeph, sizeGiB(ceph.Size), sizeGiB(minCeph), tag))
			}
			if fs := deref(ceph.FSType); fs != "" {
				c.fail(host, fmt.Sprintf("partition %s holds a %s file system; it must be raw and unformatted", labelCeph, fs))
			}
			if mp := deref(ceph.MountPoint); mp != "" {
				c.fail(host, fmt.Sprintf("partition %s is mounted at %s; it must not be mounted", labelCeph, mp))
			}
		}
	}
	return c
}
