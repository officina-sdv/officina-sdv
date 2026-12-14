// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

// fakeOTP is the one-time password the fake hands out for generate-root; the
// generated root token has the same length.
const fakeOTP = "OTPabcdefghijklmnopqrstuvwxy"

const fakePublicKey = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfakefakefakefakefakefake\n-----END PUBLIC KEY-----\n"

// baoRequest is one recorded request to the fake.
type baoRequest struct {
	Method string
	Path   string // without the /v1/ prefix
	Token  string
	Body   map[string]any
}

type kvVersion struct {
	Data      map[string]any
	Destroyed bool
}

type kvEntry struct {
	Versions []kvVersion
	Custom   map[string]any
}

// fakeBao is an in-process OpenBao HTTP API: initialisation with a static
// seal (recovery shares), audit devices, mounts, auth methods, ACL policies,
// Kubernetes auth roles, transit keys, KV version 2 with metadata, destroy and
// metadata delete, generate-root with recovery shares, and token revocation.
type fakeBao struct {
	t   *testing.T
	srv *httptest.Server

	mu           sync.Mutex
	initialised  bool
	initBodies   []map[string]any
	recoveryKeys []string
	tokens       map[string]bool
	rootTokens   []string
	audits       map[string]map[string]any
	auditWrites  []string
	mounts       map[string]map[string]any
	auths        map[string]map[string]any
	policies     map[string]string
	roles        map[string]map[string]any
	transit      map[string]map[string]any
	kv           map[string]*kvEntry
	genNonce     string
	genKeys      []string
	generated    int
	requests     []baoRequest
	failDestroy  bool

	// onRequest, when set, is called (without the lock) before a request
	// is served, for ordering assertions.
	onRequest func(r baoRequest)
}

func newFakeBao(t *testing.T) *fakeBao {
	t.Helper()
	f := &fakeBao{t: t}
	f.reset()
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// reset makes the fake an uninitialised OpenBao with empty storage, as after
// its Raft storage was deleted.
func (f *fakeBao) reset() {
	f.initialised = false
	f.recoveryKeys = nil
	f.tokens = map[string]bool{}
	// The audit devices declared in the server configuration exist from
	// the first start, with or without storage.
	f.audits = map[string]map[string]any{
		"file": {"type": "file", "options": map[string]any{"file_path": "/openbao/audit/audit.log", "mode": "0600"}},
		"http": {"type": "http", "options": map[string]any{"uri": "https://audit-collector.officina-audit-collector.svc:9880/openbao", "skip_test": "true"}},
	}
	f.mounts = map[string]map[string]any{"sys/": {"type": "system"}, "identity/": {"type": "identity"}}
	f.auths = map[string]map[string]any{"token/": {"type": "token"}}
	f.policies = map[string]string{}
	f.roles = map[string]map[string]any{}
	f.transit = map[string]map[string]any{}
	f.kv = map[string]*kvEntry{}
	f.genNonce, f.genKeys = "", nil
}

// addToken makes tok a valid token (for tests that start from a configured
// OpenBao and authenticate with a role token).
func (f *fakeBao) addToken(tok string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[tok] = true
}

func (f *fakeBao) reqs() []baoRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]baoRequest(nil), f.requests...)
}

// writes returns the recorded requests that change state.
func (f *fakeBao) writes() []baoRequest {
	var out []baoRequest
	for _, r := range f.reqs() {
		if r.Method != http.MethodGet && r.Method != "LIST" {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeBao) kvData(path string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.kv[path]
	if e == nil || len(e.Versions) == 0 || e.Versions[len(e.Versions)-1].Destroyed {
		return nil
	}
	return e.Versions[len(e.Versions)-1].Data
}

func (f *fakeBao) kvCustom(path string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.kv[path]; e != nil {
		return e.Custom
	}
	return nil
}

// putKV stores a value directly (test setup), without recording a request.
func (f *fakeBao) putKV(path string, data map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.kv[path]
	if e == nil {
		e = &kvEntry{}
		f.kv[path] = e
	}
	e.Versions = append(e.Versions, kvVersion{Data: data})
}

func (f *fakeBao) liveTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for t := range f.tokens {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func baoError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"errors": []string{msg}})
}

var unauthenticated = regexp.MustCompile(`^sys/(init|seal-status|health|generate-root/(attempt|update))$`)

func (f *fakeBao) serve(w http.ResponseWriter, hr *http.Request) {
	path := strings.TrimPrefix(hr.URL.Path, "/v1/")
	method := hr.Method
	if method == http.MethodGet && hr.URL.Query().Get("list") == "true" {
		method = "LIST"
	}
	var body map[string]any
	if hr.Body != nil {
		_ = json.NewDecoder(hr.Body).Decode(&body)
	}
	req := baoRequest{Method: method, Path: path, Token: hr.Header.Get("X-Vault-Token"), Body: body}

	if f.onRequest != nil {
		f.onRequest(req)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req)

	if !unauthenticated.MatchString(path) && !f.tokens[req.Token] {
		baoError(w, http.StatusForbidden, "permission denied")
		return
	}
	switch {
	case path == "sys/init" && method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"initialized": f.initialised}) //nolint:misspell // OpenBao's field name
	case path == "sys/init":
		if f.initialised {
			baoError(w, 400, "already initialised")
			return
		}
		f.initialised = true
		f.initBodies = append(f.initBodies, body)
		n := len(f.initBodies)
		f.recoveryKeys = nil
		for i := 1; i <= 5; i++ {
			f.recoveryKeys = append(f.recoveryKeys, base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("recovery-key-%d-init-%d", i, n))))
		}
		root := fmt.Sprintf("root-init-%d", n)
		f.tokens[root] = true
		f.rootTokens = append(f.rootTokens, root)
		// OpenBao's init response with a static seal: no unseal keys, the
		// recovery keys in hex and in base64, and the root token.
		hexKeys := make([]string, 0, len(f.recoveryKeys))
		for _, k := range f.recoveryKeys {
			raw, _ := base64.StdEncoding.DecodeString(k)
			hexKeys = append(hexKeys, fmt.Sprintf("%x", raw))
		}
		writeJSON(w, 200, map[string]any{"keys": []string{}, "keys_base64": []string{},
			"recovery_keys": hexKeys, "recovery_keys_base64": f.recoveryKeys, "root_token": root})
	case path == "sys/seal-status" || path == "sys/health":
		writeJSON(w, 200, map[string]any{"initialized": f.initialised, "sealed": false}) //nolint:misspell // OpenBao's field name
	case strings.HasPrefix(path, "sys/audit/"):
		// OpenBao 2.7.2 without unsafe_allow_api_audit_creation.
		f.auditWrites = append(f.auditWrites, method+" "+path)
		baoError(w, 400, "cannot enable audit device via API; use declarative, config-based audit device management instead")
	case path == "sys/audit":
		out := map[string]any{}
		for k, v := range f.audits {
			out[k+"/"] = v
		}
		writeJSON(w, 200, map[string]any{"data": out})
	case path == "sys/mounts" || path == "sys/auth":
		src := f.mounts
		if path == "sys/auth" {
			src = f.auths
		}
		out := map[string]any{}
		for k, v := range src {
			out[k] = v
		}
		writeJSON(w, 200, map[string]any{"data": out})
	case strings.HasPrefix(path, "sys/mounts/") || strings.HasPrefix(path, "sys/auth/"):
		dst, name := f.mounts, strings.TrimPrefix(path, "sys/mounts/")
		if strings.HasPrefix(path, "sys/auth/") {
			dst, name = f.auths, strings.TrimPrefix(path, "sys/auth/")
		}
		name = strings.TrimSuffix(name, "/") + "/"
		if _, ok := dst[name]; ok {
			baoError(w, 400, "path is already in use at "+name)
			return
		}
		dst[name] = body
		writeJSON(w, 204, nil)
	case strings.HasPrefix(path, "sys/policies/acl/") || strings.HasPrefix(path, "sys/policy/"):
		name := path[strings.LastIndex(path, "/")+1:]
		if method == http.MethodGet {
			p, ok := f.policies[name]
			if !ok {
				baoError(w, 404, "no policy")
				return
			}
			writeJSON(w, 200, map[string]any{"data": map[string]any{"policy": p}})
			return
		}
		if method == http.MethodDelete {
			delete(f.policies, name)
			writeJSON(w, 204, nil)
			return
		}
		p, _ := body["policy"].(string)
		f.policies[name] = p
		writeJSON(w, 204, nil)
	case path == "auth/kubernetes/config":
		writeJSON(w, 204, nil)
	case strings.HasPrefix(path, "auth/kubernetes/role/"):
		name := strings.TrimPrefix(path, "auth/kubernetes/role/")
		if method == http.MethodGet {
			r, ok := f.roles[name]
			if !ok {
				baoError(w, 404, "no role")
				return
			}
			writeJSON(w, 200, map[string]any{"data": r})
			return
		}
		if method == http.MethodDelete {
			delete(f.roles, name)
			writeJSON(w, 204, nil)
			return
		}
		f.roles[name] = body
		writeJSON(w, 204, nil)
	case strings.HasPrefix(path, "transit/keys/"):
		name := strings.TrimPrefix(path, "transit/keys/")
		if method == http.MethodGet {
			k, ok := f.transit[name]
			if !ok {
				baoError(w, 404, "no key")
				return
			}
			writeJSON(w, 200, map[string]any{"data": map[string]any{
				"type": k["type"], "exportable": k["exportable"] == true,
				"keys": map[string]any{"1": map[string]any{"public_key": fakePublicKey}},
			}})
			return
		}
		if _, ok := f.transit[name]; !ok {
			f.transit[name] = body
		}
		writeJSON(w, 204, nil)
	case strings.HasPrefix(path, "kv/"):
		f.serveKV(w, method, strings.TrimPrefix(path, "kv/"), body)
	case path == "sys/generate-root/attempt":
		switch method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]any{"started": f.genNonce != "", "nonce": f.genNonce, "progress": len(f.genKeys), "required": 3})
		case http.MethodDelete:
			f.genNonce, f.genKeys = "", nil
			writeJSON(w, 204, nil)
		default:
			f.genNonce, f.genKeys = "nonce-1", nil
			writeJSON(w, 200, map[string]any{"started": true, "nonce": f.genNonce, "otp": fakeOTP, "otp_length": len(fakeOTP), "progress": 0, "required": 3})
		}
	case path == "sys/generate-root/update":
		key, _ := body["key"].(string)
		nonce, _ := body["nonce"].(string)
		if nonce == "" || nonce != f.genNonce {
			baoError(w, 400, "nonce mismatch")
			return
		}
		valid := false
		for _, k := range f.recoveryKeys {
			valid = valid || k == key
		}
		if !valid {
			baoError(w, 400, "invalid recovery key")
			return
		}
		for _, k := range f.genKeys {
			if k == key {
				baoError(w, 400, "duplicate key")
				return
			}
		}
		f.genKeys = append(f.genKeys, key)
		if len(f.genKeys) < 3 {
			writeJSON(w, 200, map[string]any{"started": true, "nonce": f.genNonce, "progress": len(f.genKeys), "required": 3, "complete": false})
			return
		}
		f.generated++
		tok := fmt.Sprintf("root-gen-%019d", f.generated)
		f.tokens[tok] = true
		f.rootTokens = append(f.rootTokens, tok)
		enc := make([]byte, len(tok))
		for i := range tok {
			enc[i] = tok[i] ^ fakeOTP[i]
		}
		f.genNonce, f.genKeys = "", nil
		writeJSON(w, 200, map[string]any{"complete": true, "progress": 3, "required": 3,
			"encoded_token": base64.RawStdEncoding.EncodeToString(enc)})
	case path == "auth/token/revoke-self":
		delete(f.tokens, req.Token)
		writeJSON(w, 204, nil)
	case path == "auth/token/lookup-self":
		writeJSON(w, 200, map[string]any{"data": map[string]any{"id": req.Token}})
	default:
		baoError(w, 404, "unsupported path "+path)
	}
}

func (f *fakeBao) serveKV(w http.ResponseWriter, method, rest string, body map[string]any) {
	kind, p, _ := strings.Cut(rest, "/")
	e := f.kv[p]
	switch {
	case kind == "data" && method == http.MethodGet:
		if e == nil || len(e.Versions) == 0 || e.Versions[len(e.Versions)-1].Destroyed {
			baoError(w, 404, "")
			return
		}
		v := len(e.Versions)
		writeJSON(w, 200, map[string]any{"data": map[string]any{
			"data":     e.Versions[v-1].Data,
			"metadata": map[string]any{"version": v, "custom_metadata": e.Custom},
		}})
	case kind == "data":
		if e == nil {
			e = &kvEntry{}
			f.kv[p] = e
		}
		data, _ := body["data"].(map[string]any)
		if opts, ok := body["options"].(map[string]any); ok {
			if cas, ok := opts["cas"].(float64); ok && int(cas) != len(e.Versions) {
				baoError(w, 400, "check-and-set parameter did not match the current version")
				return
			}
		}
		e.Versions = append(e.Versions, kvVersion{Data: data})
		writeJSON(w, 200, map[string]any{"data": map[string]any{"version": len(e.Versions)}})
	case kind == "metadata" && method == http.MethodGet:
		if e == nil {
			baoError(w, 404, "")
			return
		}
		versions := map[string]any{}
		for i, v := range e.Versions {
			versions[fmt.Sprint(i+1)] = map[string]any{"destroyed": v.Destroyed}
		}
		writeJSON(w, 200, map[string]any{"data": map[string]any{
			"current_version": len(e.Versions), "custom_metadata": e.Custom, "versions": versions,
		}})
	case kind == "metadata" && method == "LIST":
		var keys []string
		for k := range f.kv {
			if r, ok := strings.CutPrefix(k, strings.TrimSuffix(p, "/")+"/"); ok {
				keys = append(keys, r)
			}
		}
		sort.Strings(keys)
		writeJSON(w, 200, map[string]any{"data": map[string]any{"keys": keys}})
	case kind == "metadata" && method == http.MethodDelete:
		if f.failDestroy {
			baoError(w, 500, "storage unavailable")
			return
		}
		delete(f.kv, p)
		writeJSON(w, 204, nil)
	case kind == "metadata":
		if e == nil {
			e = &kvEntry{}
			f.kv[p] = e
		}
		if c, ok := body["custom_metadata"].(map[string]any); ok {
			// The secret store's limits on custom metadata: 64 keys, keys of
			// 128 bytes, values of 512 bytes.
			bad := len(c) > 64
			for k, v := range c {
				s, isString := v.(string)
				bad = bad || !isString || len(k) > 128 || len(s) > 512
			}
			if bad {
				baoError(w, 400, "custom_metadata validation failed")
				return
			}
			e.Custom = c
		}
		writeJSON(w, 204, nil)
	case kind == "destroy":
		if f.failDestroy {
			baoError(w, 500, "storage unavailable")
			return
		}
		if e != nil {
			vs, _ := body["versions"].([]any)
			for _, v := range vs {
				if n, ok := v.(float64); ok && int(n) >= 1 && int(n) <= len(e.Versions) {
					e.Versions[int(n)-1].Destroyed = true
					e.Versions[int(n)-1].Data = nil
				}
			}
		}
		writeJSON(w, 204, nil)
	case kind == "delete":
		if e != nil && len(e.Versions) > 0 {
			e.Versions[len(e.Versions)-1].Destroyed = true
		}
		writeJSON(w, 204, nil)
	default:
		baoError(w, 404, "unsupported kv path")
	}
}

// kvGone reports whether no readable version of the entry is left.
func (f *fakeBao) kvGone(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.kv[path]
	if e == nil {
		return true
	}
	for _, v := range e.Versions {
		if !v.Destroyed || v.Data != nil {
			return false
		}
	}
	return true
}

// policyAllows evaluates an ACL policy text (HCL path blocks) for one path
// and capability: the most specific matching block wins, "deny" refuses.
func policyAllows(policy, path, capability string) bool {
	blocks := regexp.MustCompile(`path\s+"([^"]+)"\s*\{[^}]*?capabilities\s*=\s*\[([^\]]*)\]`).FindAllStringSubmatch(policy, -1)
	best, bestLen, found := []string(nil), -1, false
	for _, b := range blocks {
		if !pathMatches(b[1], path) {
			continue
		}
		if l := len(strings.TrimSuffix(b[1], "*")); l > bestLen || !strings.HasSuffix(b[1], "*") && l == bestLen {
			var caps []string
			for _, c := range strings.Split(b[2], ",") {
				caps = append(caps, strings.Trim(strings.TrimSpace(c), `"`))
			}
			best, bestLen, found = caps, l, true
		}
	}
	if !found {
		return false
	}
	allowed := false
	for _, c := range best {
		if c == "deny" {
			return false
		}
		allowed = allowed || c == capability
	}
	return allowed
}

func pathMatches(pattern, path string) bool {
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(strings.TrimSuffix(pattern, "*")), `\+`, `[^/]+`)
	if strings.HasSuffix(pattern, "*") {
		re += ".*"
	}
	return regexp.MustCompile(re + "$").MatchString(path)
}

func TestPolicyEvaluator(t *testing.T) {
	p := `path "kv/data/officina/*" { capabilities = ["read"] }
path "kv/data/officina/harbor/break-glass" { capabilities = ["deny"] }
path "kv/metadata/+/sso" { capabilities = ["read", "list"] }`
	cases := []struct {
		path, capability string
		want             bool
	}{
		{"kv/data/officina/pki/ca", "read", true},
		{"kv/data/officina/pki/ca", "update", false},
		{"kv/data/officina/harbor/break-glass", "read", false},
		{"kv/metadata/officina/sso", "list", true},
		{"kv/metadata/officina/x/sso", "list", false},
		{"sys/policies/acl/x", "update", false},
	}
	for _, c := range cases {
		if got := policyAllows(p, c.path, c.capability); got != c.want {
			t.Errorf("%s %s: got %v", c.path, c.capability, got)
		}
	}
}
