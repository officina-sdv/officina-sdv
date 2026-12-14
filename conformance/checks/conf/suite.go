// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package conf

import (
	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/argocdsso"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/argoserversso"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/artefactmismatch"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/auditdeviceredundancy"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/cephnodeloss"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/certrenewal"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/concurrent"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/configinvalid"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/destroyguard"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/docscommands"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/drift"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/evidenceunavailable"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/firstadmin"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/handshakererun"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/harborbreakglass"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/idempotent"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/imagescanblock"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/installtime"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/interrupted"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/keycloakbreakglass"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/noderemove"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/nosecretleak"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/operatorauth"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/planreadonly"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/pools"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/preflight"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/restartall"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/s3gate"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/secretrotation"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/testlab"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/unsealrecovery"
)

// Checks returns the conformance scenarios of the lab installation, in the
// order a full conformance run takes them: read-only and refusing scenarios
// first, then the disruptive ones, the install-time scenario last.
func Checks() []checks.Check {
	return []checks.Check{
		configinvalid.Check,
		preflight.Check,
		planreadonly.Check,
		concurrent.Check,
		artefactmismatch.Check,
		evidenceunavailable.Check,
		s3gate.Check,
		imagescanblock.Check,
		nosecretleak.Check,
		operatorauth.Check,
		firstadmin.Check,
		harborbreakglass.Check,
		keycloakbreakglass.Check,
		argocdsso.Check,
		argoserversso.Check,
		secretrotation.Check,
		handshakererun.Check,
		idempotent.Check,
		drift.Check,
		certrenewal.Check,
		auditdeviceredundancy.Check,
		unsealrecovery.Check,
		interrupted.Check,
		pools.Check,
		noderemove.Check,
		cephnodeloss.Check,
		restartall.Check,
		destroyguard.Check,
		installtime.Check,
		testlab.Check,
		// It confirms the checks above, so it comes last.
		docscommands.Check,
	}
}

// DocsCommands returns, per scenario, the documented command forms it runs
// and reports; conf.docs-commands confirms the entries delegated to it.
func DocsCommands() map[string][]string {
	return map[string][]string{
		configinvalid.Name:      configinvalid.DocsCommands,
		preflight.Name:          preflight.DocsCommands,
		planreadonly.Name:       planreadonly.DocsCommands,
		nosecretleak.Name:       nosecretleak.DocsCommands,
		operatorauth.Name:       operatorauth.DocsCommands,
		harborbreakglass.Name:   harborbreakglass.DocsCommands,
		keycloakbreakglass.Name: keycloakbreakglass.DocsCommands,
		idempotent.Name:         idempotent.DocsCommands,
		drift.Name:              drift.DocsCommands,
		unsealrecovery.Name:     unsealrecovery.DocsCommands,
		pools.Name:              pools.DocsCommands,
		destroyguard.Name:       destroyguard.DocsCommands,
		installtime.Name:        installtime.DocsCommands,
		testlab.Name:            testlab.DocsCommands,
		argocdsso.Name:          argocdsso.DocsCommands,
	}
}

func init() {
	for _, c := range Checks() {
		checks.Register(c)
	}
}
