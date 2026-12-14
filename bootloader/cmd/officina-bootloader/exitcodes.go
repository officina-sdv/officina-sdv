// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

// Exit status of officina-bootloader.
const (
	exitOK                = 0
	exitInternal          = 1
	exitConfig            = 2
	exitEnvironment       = 3
	exitDestroyRefused    = 4
	exitSmokeOrDeviation  = 5
	exitEvidenceNotStored = 6
	exitLocked            = 7
	exitArtefact          = 8
	exitNotAuthorised     = 9
)

var exitMeanings = map[int]string{
	exitOK:                "success",
	exitInternal:          "internal error",
	exitConfig:            "invalid configuration, secret file or flags",
	exitEnvironment:       "environment check failed or apply blocker present",
	exitDestroyRefused:    "destroy refused",
	exitSmokeOrDeviation:  "smoke check failed or deviations found",
	exitEvidenceNotStored: "evidence record not stored (kept locally as pending-upload)",
	exitLocked:            "another run holds the run lock",
	exitArtefact:          "pinned artefact unavailable or mismatched, or deployer image not verified",
	exitNotAuthorised:     "operator not authenticated or role not sufficient",
}

// exitMeaning describes an exit status, or returns "" for an unknown one.
func exitMeaning(code int) string { return exitMeanings[code] }

// exitError carries an exit status and a machine-readable error name.
type exitError struct {
	code    int
	name    string
	msg     string
	command string
	// quiet is set when the command has already written its JSON document,
	// so that no second document is written on stdout.
	quiet bool
}

func (e *exitError) Error() string { return e.msg }
