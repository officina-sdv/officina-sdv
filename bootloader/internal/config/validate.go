// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

const (
	apiVersion = "bootloader.officina-sdv.github.io/v1alpha1"
	kind       = "LabConfig"

	minServers       = 3
	maxAdminName     = 128
	minRetentionDays = 1
	maxRetentionDays = 3650
	minMaxAgeDays    = 7
	maxMaxAgeDays    = 365
)

var (
	dnsLabelRe   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsZoneRe    = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	userRe       = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	commitRe     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	secretPathRe = regexp.MustCompile(`^/run/secrets/officina/[^/]+$`)
	loopDeviceRe = regexp.MustCompile(`^/dev/loop[0-9]+$`)
	// digestRefRe is <registry>/<repository>@sha256:<digest>, no tag.
	digestRefRe = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$`)
)

// Pools are the node pool names.
var Pools = []string{"platform", "storage", "build", "rbe", "vecu", "sim", "rt-hil", "ai"}

// object describes the fields allowed in one mapping.
type object map[string]rule

// rule checks one field. A nil rule only allows the field.
type rule func(v *validator, path string, value any)

type validator struct {
	errs []FieldError
}

func (v *validator) fail(path, reason string) {
	v.errs = append(v.errs, FieldError{Field: path, Reason: reason})
}

func validate(root map[string]any) []FieldError {
	v := &validator{}
	required := []string{"apiVersion", "kind", "lab", "ingress", "certificateAuthority", "administrator"}
	fields := topLevel()
	if _, existing := root["existingCluster"]; existing {
		// A lab on an existing cluster has no servers to reach: their
		// fields are refused, not checked.
		for _, k := range []string{"servers", "access"} {
			fields[k] = func(v *validator, path string, _ any) { v.fail(path, "must be absent with existingCluster") }
		}
	} else {
		required = append(required, "servers", "access")
	}
	v.object("", root, fields, required)
	if len(v.errs) == 0 {
		v.profileRules(root)
	}
	return v.errs
}

// profileRules are the rules between fields: the small profile and a
// test-only handshake image only on a test lab, and an existing cluster only
// on the small profile.
func (v *validator) profileRules(root map[string]any) {
	profile, _ := root["profile"].(string)
	if profile == "" {
		profile = DefaultProfile
	}
	if _, existing := root["existingCluster"]; existing && profile != ProfileSmall {
		v.fail("existingCluster", "an existing cluster is allowed only with profile: small")
		return
	}
	enabled := false
	if c, ok := root["conformance"].(map[string]any); ok {
		enabled, _ = c["enabled"].(bool)
		if _, pinned := c["handshakeImage"]; pinned && !enabled {
			v.fail("conformance.handshakeImage", "a test-only image is allowed only on test labs; set conformance.enabled: true")
		}
	}
	if profile == ProfileSmall {
		if !enabled {
			v.fail("profile", "the small profile is allowed only on test labs; set conformance.enabled: true")
		}
	}
}

func topLevel() object {
	return object{
		"apiVersion": constant(apiVersion),
		"kind":       constant(kind),
		"lab": mapping(object{
			"name":    pattern(dnsLabelRe, "must be a DNS label"),
			"dnsZone": dnsZone,
		}, "name", "dnsZone"),
		"ingress": mapping(object{"address": ipAddress}, "address"),
		"servers": servers,
		"certificateAuthority": mapping(object{
			"certificate": absolutePath,
			"privateKey":  secretFileRef,
		}, "certificate", "privateKey"),
		"administrator": mapping(object{
			"email": email,
			"name":  maxLength(maxAdminName),
		}, "email"),
		"access": mapping(object{
			"user":          pattern(userRe, "must be a valid user name"),
			"sshPrivateKey": secretFileRef,
			"knownHosts":    absolutePath,
		}, "user", "sshPrivateKey", "knownHosts"),
		"git": mapping(object{
			"url":      gitURL,
			"revision": pattern(commitRe, "must be a commit SHA (40 lower-case hex digits); branch and tag names are refused"),
		}),
		"evidence": mapping(object{"retentionDays": integerRange(minRetentionDays, maxRetentionDays)}),
		"secrets":  mapping(object{"maxAgeDays": integerRange(minMaxAgeDays, maxMaxAgeDays)}),
		"poc":      mapping(object{"cephAuthWarningReadiness": mapping(object{"enabled": boolean})}),
		"conformance": mapping(object{"enabled": boolean,
			"handshakeImage": pattern(digestRefRe, "must name an image by digest: <registry>/<repository>@sha256:<digest>")}),
		"profile": oneOf(Profiles),
		"existingCluster": mapping(object{
			"kubeconfig":  secretFileRef,
			"cephDevices": cephDevices,
		}, "kubeconfig", "cephDevices"),
	}
}

func oneOf(values []string) rule {
	return func(v *validator, path string, value any) {
		if s, ok := str(v, path, value); ok && !slices.Contains(values, s) {
			v.fail(path, "must be one of "+strings.Join(values, ", "))
		}
	}
}

func cephDevices(v *validator, path string, value any) {
	list, ok := value.([]any)
	if !ok {
		v.fail(path, "must be a list")
		return
	}
	if len(list) < minServers {
		v.fail(path, "at least three devices are required, one per node")
	}
	device := object{
		"node":   pattern(dnsLabelRe, "must be a DNS label"),
		"device": pattern(loopDeviceRe, "must be a loop device /dev/loop<n>"),
	}
	for i, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			v.fail(index(path, i), "must be a mapping")
			continue
		}
		v.object(index(path, i), m, device, []string{"node", "device"})
	}
}

func (v *validator) object(path string, m map[string]any, fields object, required []string) {
	for _, r := range required {
		if _, ok := m[r]; !ok {
			v.fail(join(path, r), "required field is missing")
		}
	}
	for _, k := range sortedKeys(m) {
		r, ok := fields[k]
		if !ok {
			v.fail(join(path, k), "unknown field")
			continue
		}
		if r != nil {
			r(v, join(path, k), m[k])
		}
	}
}

func mapping(fields object, required ...string) rule {
	return func(v *validator, path string, value any) {
		m, ok := value.(map[string]any)
		if !ok {
			v.fail(path, "must be a mapping")
			return
		}
		v.object(path, m, fields, required)
	}
}

func str(v *validator, path string, value any) (string, bool) {
	s, ok := value.(string)
	if !ok {
		v.fail(path, "must be a string")
	}
	return s, ok
}

func constant(want string) rule {
	return func(v *validator, path string, value any) {
		if s, ok := str(v, path, value); ok && s != want {
			v.fail(path, "must be "+want)
		}
	}
}

func pattern(re *regexp.Regexp, reason string) rule {
	return func(v *validator, path string, value any) {
		if s, ok := str(v, path, value); ok && !re.MatchString(s) {
			v.fail(path, reason)
		}
	}
}

func dnsZone(v *validator, path string, value any) {
	if s, ok := str(v, path, value); ok && (len(s) > 253 || !dnsZoneRe.MatchString(s)) {
		v.fail(path, "must be a DNS zone")
	}
}

func ipAddress(v *validator, path string, value any) {
	s, ok := str(v, path, value)
	if !ok {
		return
	}
	if _, err := netip.ParseAddr(s); err != nil || strings.Contains(s, "%") {
		v.fail(path, "must be an IPv4 or IPv6 address")
	}
}

func absolutePath(v *validator, path string, value any) {
	if s, ok := str(v, path, value); ok && !strings.HasPrefix(s, "/") {
		v.fail(path, "must be an absolute path")
	}
}

func secretFileRef(v *validator, path string, value any) {
	mapping(object{
		"path": pattern(secretPathRe, "secret file must be under /run/secrets/officina/"),
	}, "path")(v, path, value)
}

func email(v *validator, path string, value any) {
	s, ok := str(v, path, value)
	if !ok {
		return
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" || !strings.Contains(s[strings.LastIndex(s, "@")+1:], ".") {
		v.fail(path, "must be an email address")
	}
}

func maxLength(n int) rule {
	return func(v *validator, path string, value any) {
		if s, ok := str(v, path, value); ok && utf8.RuneCountInString(s) > n {
			v.fail(path, fmt.Sprintf("must be at most %d characters", n))
		}
	}
}

func gitURL(v *validator, path string, value any) {
	s, ok := str(v, path, value)
	if !ok {
		return
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		v.fail(path, "must be an absolute URL")
	}
}

func integerRange(lo, hi int) rule {
	reason := fmt.Sprintf("must be between %d and %d", lo, hi)
	return func(v *validator, path string, value any) {
		n, ok := value.(json.Number)
		if !ok {
			v.fail(path, "must be an integer; "+reason)
			return
		}
		i, err := strconv.ParseInt(n.String(), 10, 64)
		if err != nil {
			v.fail(path, "must be an integer; "+reason)
			return
		}
		if i < int64(lo) || i > int64(hi) {
			v.fail(path, reason)
		}
	}
}

func servers(v *validator, path string, value any) {
	list, ok := value.([]any)
	if !ok {
		v.fail(path, "must be a list")
		return
	}
	if len(list) < minServers {
		v.fail(path, fmt.Sprintf("at least three servers are required, %d given", len(list)))
	}
	hostnames := map[string]bool{}
	addresses := map[netip.Addr]bool{}
	server := object{
		"hostname":     pattern(dnsLabelRe, "must be a DNS label"),
		"address":      ipAddress,
		"pool":         pool,
		"controlPlane": boolean,
	}
	for i, e := range list {
		p := index(path, i)
		m, ok := e.(map[string]any)
		if !ok {
			v.fail(p, "must be a mapping")
			continue
		}
		v.object(p, m, server, []string{"hostname", "address"})
		if h, ok := m["hostname"].(string); ok {
			if hostnames[h] {
				v.fail(p+".hostname", "hostname is not unique")
			}
			hostnames[h] = true
		}
		if s, ok := m["address"].(string); ok {
			if a, err := netip.ParseAddr(s); err == nil {
				if addresses[a.Unmap()] {
					v.fail(p+".address", "address is not unique")
				}
				addresses[a.Unmap()] = true
			}
		}
	}
}

func pool(v *validator, path string, value any) {
	s, ok := str(v, path, value)
	if !ok {
		return
	}
	for _, p := range Pools {
		if s == p {
			return
		}
	}
	v.fail(path, "unknown node pool; must be one of "+strings.Join(Pools, ", "))
}

func boolean(v *validator, path string, value any) {
	if _, ok := value.(bool); !ok {
		v.fail(path, "must be true or false")
	}
}

// validateSchema checks the document against the public lab-config schema as
// well, so that the hand-written rules and the schema cannot drift apart
// silently. The schema's own messages may quote values, so only the field is
// reported.
func validateSchema(root map[string]any) []FieldError {
	doc, err := schemas.DecodeJSON(mustJSON(root))
	if err != nil {
		return []FieldError{{Field: "(document)", Reason: "cannot be decoded"}}
	}
	err = schemas.Validate("lab-config", doc)
	if err == nil {
		return nil
	}
	vs := schemas.Violations(err)
	if len(vs) == 0 {
		return []FieldError{{Field: "(document)", Reason: "cannot be checked against the lab configuration schema"}}
	}
	out := make([]FieldError, 0, len(vs))
	for _, viol := range vs {
		out = append(out, FieldError{Field: dotted(viol.Path), Reason: "does not match the lab configuration schema"})
	}
	return out
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("null")
	}
	return b
}

// dotted turns a JSON pointer into the dotted field path of the errors.
func dotted(ptr string) string {
	if ptr == "" {
		return "(document)"
	}
	var b strings.Builder
	for _, part := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		part = strings.NewReplacer("~1", "/", "~0", "~").Replace(part)
		if _, err := strconv.Atoi(part); err == nil {
			b.WriteString("[" + part + "]")
			continue
		}
		if b.Len() > 0 {
			b.WriteString(".")
		}
		b.WriteString(part)
	}
	return b.String()
}
