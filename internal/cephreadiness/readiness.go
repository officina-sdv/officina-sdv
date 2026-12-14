// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package cephreadiness validates bounded Ceph observations and short-lived receipts.
// Callers own authentication, trusted desired topology, clock qualification and I/O.
package cephreadiness

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"time"
)

// Bounds are the initial small-lab observation envelope, not measured capacity.
const (
	MaxOutputBytes              = 2 << 20
	MaxReceiptBytes             = 64 << 10
	MaxEntries                  = 64
	MaxOSDs                     = 16
	MaxAgeSeconds         int64 = 60
	ClockErrorSeconds     int64 = 5
	SampleDeadlineSeconds int64 = 10
)

// Policy is trusted desired configuration. ExpectedOSDs must not come from the sample.
type Policy struct {
	Enabled         bool
	Profile         string
	Conformance     bool
	ExistingCluster bool
	Store           string
	ExpectedOSDs    []int
	DesiredDevices  []Device `json:",omitempty"`
	GitRevision     string
	ProducerDigest  string
}

// Identity binds a receipt to resource incarnations and the Ceph cluster.
type Identity struct {
	ClusterUID      string `json:"clusterUID"`
	Generation      int64  `json:"generation"`
	FSID            string `json:"fsid"`
	StoreUID        string `json:"storeUID"`
	StoreGeneration int64  `json:"storeGeneration"`
}

// State is the independently read Kubernetes readiness state at evaluation.
type State struct {
	Identity                Identity
	Ready                   bool
	StoreReady              bool
	ObservedGeneration      int64
	StoreObservedGeneration int64
}

// Sample brackets a status response with two OSD map responses.
type Sample struct {
	StartedAt, CompletedAt int64
	Before, Status, After  []byte
}

// Warning preserves a reported warning without granting it general exemption.
type Warning struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Muted    bool   `json:"muted"`
}

// Pool is the replication configuration reported by an OSD map.
type Pool struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Type    int64  `json:"type"`
	Size    int64  `json:"size"`
	MinSize int64  `json:"minSize"`
}

// OSD describes membership and availability in the OSD map.
type OSD struct {
	ID int64 `json:"id"`
	Up int64 `json:"up"`
	In int64 `json:"in"`
}

// PGState counts placement groups in one exact state.
type PGState struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Facts are projected observations, never a precomputed readiness authority.
type Facts struct {
	FSID     string    `json:"fsid"`
	Epoch    int64     `json:"epoch"`
	Health   string    `json:"health"`
	Checks   []Warning `json:"checks"`
	NumOSDs  int64     `json:"numOSDs"`
	NumUp    int64     `json:"numUp"`
	NumIn    int64     `json:"numIn"`
	NumPGs   int64     `json:"numPGs"`
	NumPools int64     `json:"numPools"`
	OSDs     []OSD     `json:"osds"`
	PGStates []PGState `json:"pgStates"`
	Pools    []Pool    `json:"pools"`
}

// Receipt contains only observations and their identity/time binding. It has no ready flag.
type Receipt struct {
	Version      int      `json:"version"`
	PolicyDigest string   `json:"policyDigest"`
	Identity     Identity `json:"identity"`
	StartedAt    int64    `json:"startedAt"`
	CompletedAt  int64    `json:"completedAt"`
	Facts        Facts    `json:"facts"`
}

// Decision reports the retained warning names on successful readiness evaluation.
type Decision struct{ Warnings []string }

var (
	storeName   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	revision    = regexp.MustCompile(`^[a-f0-9]{40}$`)
	digest      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	fsidPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
)

func policyHash(p Policy) (string, error) {
	if !p.Enabled || p.Profile != "small" || !p.Conformance || !p.ExistingCluster {
		return "", errors.New("readiness allowance requires explicit isolated PoC configuration")
	}
	if !storeName.MatchString(p.Store) || !revision.MatchString(p.GitRevision) || !digest.MatchString(p.ProducerDigest) {
		return "", errors.New("invalid readiness policy identity")
	}
	if (len(p.ExpectedOSDs) < 3 || len(p.ExpectedOSDs) > MaxOSDs) && (len(p.ExpectedOSDs) != 0 || len(p.DesiredDevices) < 3) {
		return "", errors.New("invalid expected OSD membership")
	}
	p.ExpectedOSDs = slices.Clone(p.ExpectedOSDs)
	sort.Ints(p.ExpectedOSDs)
	for i, n := range p.ExpectedOSDs {
		if n < 0 || (i > 0 && n == p.ExpectedOSDs[i-1]) {
			return "", errors.New("invalid expected OSD identity")
		}
	}
	if len(p.DesiredDevices) > 0 {
		if len(p.DesiredDevices) < 3 || len(p.DesiredDevices) > MaxOSDs {
			return "", errors.New("invalid desired topology")
		}
		p.DesiredDevices = slices.Clone(p.DesiredDevices)
		sort.Slice(p.DesiredDevices, func(i, j int) bool { return p.DesiredDevices[i].Node < p.DesiredDevices[j].Node })
		for i, d := range p.DesiredDevices {
			if !storeName.MatchString(d.Node) || d.Device == "" || len(d.Device) > 256 || (i > 0 && d.Node == p.DesiredDevices[i-1].Node) {
				return "", errors.New("invalid desired device identity")
			}
		}
		p.ExpectedOSDs = nil
	}
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func validState(st State) error {
	id := st.Identity
	if id.ClusterUID == "" || id.StoreUID == "" || len(id.ClusterUID) > 128 || len(id.StoreUID) > 128 || id.Generation < 1 || id.StoreGeneration < 1 || !fsidPattern.MatchString(id.FSID) {
		return errors.New("invalid cluster identity")
	}
	if !st.Ready || !st.StoreReady || st.ObservedGeneration != id.Generation || st.StoreObservedGeneration != id.StoreGeneration {
		return errors.New("cluster or object store is not ready at its generation")
	}
	return nil
}

func validTimes(start, end int64) error {
	if start <= 0 || end < start || end-start > SampleDeadlineSeconds {
		return errors.New("invalid observation duration")
	}
	return nil
}

// Observe validates a complete observation; errors contain no raw source output.
func Observe(p Policy, st State, s Sample) (Receipt, error) {
	hash, err := policyHash(p)
	if err != nil {
		return Receipt{}, err
	}
	if err = validState(st); err != nil {
		return Receipt{}, err
	}
	if err = validTimes(s.StartedAt, s.CompletedAt); err != nil {
		return Receipt{}, err
	}
	before, err := parseMap(s.Before)
	if err != nil {
		return Receipt{}, err
	}
	after, err := parseMap(s.After)
	if err != nil {
		return Receipt{}, err
	}
	if !reflect.DeepEqual(before, after) {
		return Receipt{}, errors.New("OSD map changed during observation")
	}
	facts, err := parseStatus(s.Status)
	if err != nil {
		return Receipt{}, err
	}
	if facts.FSID != before.FSID || facts.Epoch != before.Epoch {
		return Receipt{}, errors.New("status and OSD map identity differ")
	}
	facts.OSDs = before.OSDs
	facts.Pools = before.Pools
	if _, err = decide(p, st.Identity, facts); err != nil {
		return Receipt{}, err
	}
	r := Receipt{Version: 1, PolicyDigest: hash, Identity: st.Identity, StartedAt: s.StartedAt, CompletedAt: s.CompletedAt, Facts: facts}
	if _, err = Encode(r); err != nil {
		return Receipt{}, err
	}
	return r, nil
}

// Encode rejects receipts larger than the transport bound.
func Encode(r Receipt) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxReceiptBytes {
		return nil, errors.New("readiness receipt exceeds size bound")
	}
	return b, nil
}

// Check independently checks identity, facts and conservative age using a trusted clock.
// This is not authentication of the publisher; the caller enforces writer authority.
func Check(p Policy, st State, data []byte, now time.Time) (Decision, error) {
	hash, err := policyHash(p)
	if err != nil {
		return Decision{}, err
	}
	if err = validState(st); err != nil {
		return Decision{}, err
	}
	if err = validateJSON(data, MaxReceiptBytes); err != nil {
		return Decision{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Receipt
	if err = dec.Decode(&r); err != nil {
		return Decision{}, errors.New("malformed readiness receipt")
	}
	// Typed decoding alone defaults omitted false/zero facts. Require the full
	// normalised schema, including every nested field, before evaluating it.
	original, err := rawObject(data)
	if err != nil {
		return Decision{}, err
	}
	canonical, err := Encode(r)
	if err != nil {
		return Decision{}, err
	}
	normalised, err := rawObject(canonical)
	if err != nil || !reflect.DeepEqual(original, normalised) {
		return Decision{}, errors.New("incomplete readiness receipt")
	}
	if r.Version != 1 || r.PolicyDigest != hash || r.Identity != st.Identity {
		return Decision{}, errors.New("readiness receipt identity mismatch")
	}
	if err = validTimes(r.StartedAt, r.CompletedAt); err != nil {
		return Decision{}, err
	}
	sec := now.Unix()
	if sec < r.CompletedAt || sec-r.StartedAt >= MaxAgeSeconds-ClockErrorSeconds {
		return Decision{}, errors.New("readiness receipt is future-dated or expired")
	}
	return decide(p, st.Identity, r.Facts)
}

func decide(p Policy, id Identity, f Facts) (Decision, error) {
	if len(p.ExpectedOSDs) < 3 || len(p.ExpectedOSDs) > MaxOSDs {
		return Decision{}, errors.New("missing independently resolved OSD membership")
	}
	if f.FSID != id.FSID || f.Epoch <= 0 {
		return Decision{}, errors.New("invalid observed cluster identity")
	}
	if f.NumOSDs != int64(len(p.ExpectedOSDs)) || f.NumUp != f.NumOSDs || f.NumIn != f.NumOSDs || len(f.OSDs) != len(p.ExpectedOSDs) {
		return Decision{}, errors.New("OSD availability or membership mismatch")
	}
	expected := make(map[int64]bool, len(p.ExpectedOSDs))
	for _, n := range p.ExpectedOSDs {
		expected[int64(n)] = true
	}
	for _, osd := range f.OSDs {
		if !expected[osd.ID] || osd.Up != 1 || osd.In != 1 {
			return Decision{}, errors.New("OSD unavailable or unexpected")
		}
		delete(expected, osd.ID)
	}
	if f.NumPGs <= 0 || f.NumPGs > 1<<31 || len(f.PGStates) != 1 || f.PGStates[0].Name != "active+clean" || f.PGStates[0].Count != f.NumPGs {
		return Decision{}, errors.New("placement groups are not all active+clean")
	}
	if len(f.Pools) < 8 || len(f.Pools) > MaxEntries || f.NumPools != int64(len(f.Pools)) {
		return Decision{}, errors.New("pool inventory mismatch")
	}
	names := map[string]bool{}
	ids := map[int64]bool{}
	for _, pool := range f.Pools {
		if pool.ID < 0 || ids[pool.ID] || pool.Name == "" || len(pool.Name) > 128 || names[pool.Name] || pool.Type != 1 || pool.Size != 3 || pool.MinSize != 2 {
			return Decision{}, errors.New("pool replication policy mismatch")
		}
		ids[pool.ID] = true
		names[pool.Name] = true
	}
	for _, name := range RequiredPools(p.Store) {
		if !names[name] {
			return Decision{}, errors.New("required object store pool missing")
		}
	}
	result := Decision{}
	switch f.Health {
	case "HEALTH_OK":
		if len(f.Checks) != 0 {
			return Decision{}, errors.New("healthy status contains findings")
		}
	case "HEALTH_WARN":
		if len(f.Checks) < 1 || len(f.Checks) > 2 {
			return Decision{}, errors.New("warning set is not allowed")
		}
	default:
		return Decision{}, errors.New("ceph health is not ready")
	}
	seen := map[string]bool{}
	for _, w := range f.Checks {
		if (w.Name != "AUTH_INSECURE_KEYS_ALLOWED" && w.Name != "AUTH_INSECURE_KEYS_CREATABLE") || seen[w.Name] || w.Severity != "HEALTH_WARN" || w.Muted || w.Message == "" || len(w.Message) > 4096 {
			return Decision{}, errors.New("unexpected or malformed Ceph warning")
		}
		seen[w.Name] = true
		result.Warnings = append(result.Warnings, w.Name)
	}
	sort.Strings(result.Warnings)
	return result, nil
}

// RequiredPools returns the non-shared Rook object-store pool inventory.
func RequiredPools(store string) []string {
	out := []string{".rgw.root"}
	for _, suffix := range []string{"rgw.control", "rgw.meta", "rgw.log", "rgw.buckets.index", "rgw.buckets.non-ec", "rgw.otp", "rgw.buckets.data"} {
		out = append(out, store+"."+suffix)
	}
	return out
}

// validateJSON bounds nesting and rejects duplicate keys before typed decoding.
func validateJSON(data []byte, limit int) error {
	if len(data) == 0 || len(data) > limit {
		return errors.New("JSON input exceeds bounds")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := jsonValue(d, 0); err != nil {
		return errors.New("malformed or duplicate JSON")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON content")
	}
	return nil
}
func jsonValue(d *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("JSON nesting exceeds bound")
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return err
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return errors.New("duplicate JSON key")
			}
			seen[s] = true
			if err = jsonValue(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err = jsonValue(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	_, err = d.Token()
	return err
}

type projection struct{ err error }

func (p *projection) object(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		p.err = errors.New("missing or invalid object")
	}
	return m
}
func (p *projection) number(v any) int64 {
	n, ok := v.(json.Number)
	if !ok {
		p.err = errors.New("missing or invalid integer")
		return 0
	}
	x, e := n.Int64()
	if e != nil || x < 0 {
		p.err = errors.New("invalid nonnegative integer")
	}
	return x
}
func (p *projection) text(v any) string {
	s, ok := v.(string)
	if !ok || s == "" {
		p.err = errors.New("missing or invalid text")
	}
	return s
}
func (p *projection) boolean(v any) bool {
	b, ok := v.(bool)
	if !ok {
		p.err = errors.New("missing or invalid boolean")
	}
	return b
}
func (p *projection) array(v any, max int) []any {
	a, ok := v.([]any)
	if !ok || len(a) > max {
		p.err = errors.New("missing or oversized array")
		return nil
	}
	return a
}
func rawObject(data []byte) (map[string]any, error) {
	if err := validateJSON(data, MaxOutputBytes); err != nil {
		return nil, err
	}
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&m); err != nil || m == nil {
		return nil, errors.New("invalid observation object")
	}
	return m, nil
}
func parseStatus(data []byte) (Facts, error) {
	m, err := rawObject(data)
	if err != nil {
		return Facts{}, err
	}
	p := projection{}
	h := p.object(m["health"])
	o := p.object(m["osdmap"])
	pg := p.object(m["pgmap"])
	f := Facts{FSID: p.text(m["fsid"]), Epoch: p.number(o["epoch"]), Health: p.text(h["status"]), NumOSDs: p.number(o["num_osds"]), NumUp: p.number(o["num_up_osds"]), NumIn: p.number(o["num_in_osds"]), NumPGs: p.number(pg["num_pgs"]), NumPools: p.number(pg["num_pools"])}
	checks := p.object(h["checks"])
	if len(checks) > MaxEntries {
		return Facts{}, errors.New("too many health checks")
	}
	for name, v := range checks {
		c := p.object(v)
		summary := p.object(c["summary"])
		f.Checks = append(f.Checks, Warning{Name: name, Severity: p.text(c["severity"]), Message: p.text(summary["message"]), Muted: p.boolean(c["muted"])})
	}
	sort.Slice(f.Checks, func(i, j int) bool { return f.Checks[i].Name < f.Checks[j].Name })
	if len(p.array(h["mutes"], MaxEntries)) != 0 {
		return Facts{}, errors.New("muted health findings")
	}
	for _, v := range p.array(pg["pgs_by_state"], MaxEntries) {
		g := p.object(v)
		f.PGStates = append(f.PGStates, PGState{Name: p.text(g["state_name"]), Count: p.number(g["count"])})
	}
	if p.err != nil {
		return Facts{}, fmt.Errorf("invalid status: %w", p.err)
	}
	return f, nil
}
func parseMap(data []byte) (Facts, error) {
	m, err := rawObject(data)
	if err != nil {
		return Facts{}, err
	}
	p := projection{}
	f := Facts{FSID: p.text(m["fsid"]), Epoch: p.number(m["epoch"])}
	for _, v := range p.array(m["pools"], MaxEntries) {
		pool := p.object(v)
		f.Pools = append(f.Pools, Pool{ID: p.number(pool["pool"]), Name: p.text(pool["pool_name"]), Type: p.number(pool["type"]), Size: p.number(pool["size"]), MinSize: p.number(pool["min_size"])})
	}
	for _, v := range p.array(m["osds"], MaxOSDs) {
		osd := p.object(v)
		f.OSDs = append(f.OSDs, OSD{ID: p.number(osd["osd"]), Up: p.number(osd["up"]), In: p.number(osd["in"])})
	}
	sort.Slice(f.Pools, func(i, j int) bool { return f.Pools[i].ID < f.Pools[j].ID })
	sort.Slice(f.OSDs, func(i, j int) bool { return f.OSDs[i].ID < f.OSDs[j].ID })
	if p.err != nil {
		return Facts{}, fmt.Errorf("invalid OSD map: %w", p.err)
	}
	return f, nil
}
