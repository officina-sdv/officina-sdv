// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package all links every check package, so that importing it registers every
// check in the default registry.
package all

import (
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/charts"       // ci.charts
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/docscommands" // ci.docs-commands
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/lint"         // ci.lint
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/policytests"  // ci.policy-tests
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/repro"        // ci.repro
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/schemas"      // ci.schemas
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/signoff"      // ci.signoff
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/spdx"         // ci.spdx
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/ci/unit"         // ci.unit
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/conf"            // conf.*
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/smoke"           // smoke.*
	_ "github.com/officina-sdv/officina-sdv/conformance/lockcheck"              // ci.lockcheck, ci.exceptions
)
