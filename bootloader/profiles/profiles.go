// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package profiles exposes the deployer's lab profiles to the conformance
// suite and the repository tooling: the profile files are read and merged
// by the deployer's configuration package, which is their single source.
package profiles

import "github.com/officina-sdv/officina-sdv/bootloader/internal/config"

// Profile is the effective value set of a profile.
type Profile = config.Profile

// PreflightMinimums are the server minimums of a profile.
type PreflightMinimums = config.PreflightMinimums

// NotApplicable is a check, or a part of one, that does not apply to a lab.
type NotApplicable = config.NotApplicable

// Profile names, targets and files.
const (
	Small         = config.ProfileSmall
	Minimum       = config.ProfileMinimum
	Reference     = config.ProfileReference
	Default       = config.DefaultProfile
	TargetServers = config.TargetServers
	TargetKind    = config.TargetKind
	Dir           = config.ProfilesDir
	DefaultsFile  = config.DefaultsFile
)

var (
	// Names are the allowed profile names.
	Names = config.Profiles
	// LoadProfile reads the effective values of a profile from a directory.
	LoadProfile = config.LoadProfile
	// MergeValues merges an overlay over a base: maps merge, scalars and
	// lists replace.
	MergeValues = config.MergeValues
)
