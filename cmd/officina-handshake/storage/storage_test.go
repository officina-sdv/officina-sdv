// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

const (
	issuer   = "https://kubernetes.default.svc.cluster.local"
	audience = "sts.rgw.officina"
	deployer = "system:serviceaccount:officina-system:officina-bootloader"

	collectorUID  = "officina-audit-collector"
	collectorPath = "kv/officina/rgw/audit-collector"
)

var now = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

// fakeRGW is an in-memory RGW (buckets, OIDC providers, STS roles, users and
// keys) that records every call.
type fakeRGW struct {
	buckets   map[string]storage.Bucket
	providers []storage.OIDCProvider
	roles     map[string]storage.Role
	users     map[string]storage.User
	keys      map[string][]storage.AccessKey
	calls     []string
	seq       int
	// policyErr makes every write of a user's inline policy fail.
	policyErr error
}

func newRGW() *fakeRGW {
	return &fakeRGW{
		buckets: map[string]storage.Bucket{},
		roles:   map[string]storage.Role{},
		users:   map[string]storage.User{},
		keys:    map[string][]storage.AccessKey{},
	}
}

func (f *fakeRGW) call(name string) { f.calls = append(f.calls, name) }

func (f *fakeRGW) GetBucket(_ context.Context, name string) (*storage.Bucket, error) {
	f.call("GetBucket")
	b, ok := f.buckets[name]
	if !ok {
		return nil, nil
	}
	return &b, nil
}

func (f *fakeRGW) CreateBucket(_ context.Context, b storage.Bucket) error {
	f.call("CreateBucket")
	f.buckets[b.Name] = b
	return nil
}

func (f *fakeRGW) ListOIDCProviders(context.Context) ([]storage.OIDCProvider, error) {
	f.call("ListOIDCProviders")
	return slices.Clone(f.providers), nil
}

func (f *fakeRGW) CreateOIDCProvider(_ context.Context, p storage.OIDCProvider) error {
	f.call("CreateOIDCProvider")
	f.providers = append(f.providers, p)
	return nil
}

func (f *fakeRGW) GetRole(_ context.Context, name string) (*storage.Role, error) {
	f.call("GetRole")
	r, ok := f.roles[name]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func (f *fakeRGW) CreateRole(_ context.Context, r storage.Role) error {
	f.call("CreateRole")
	f.roles[r.Name] = r
	return nil
}

func (f *fakeRGW) UpdateRole(_ context.Context, r storage.Role) error {
	f.call("UpdateRole")
	f.roles[r.Name] = r
	return nil
}

func (f *fakeRGW) GetUser(_ context.Context, uid string) (*storage.User, error) {
	f.call("GetUser")
	u, ok := f.users[uid]
	if !ok {
		return nil, nil
	}
	return &u, nil
}

// CreateUser creates the user and then writes its policy, as the gateway's
// APIs do: when the policy is refused, the user stays without one.
func (f *fakeRGW) CreateUser(_ context.Context, u storage.User) error {
	f.call("CreateUser")
	if f.policyErr != nil {
		u.Policy = storage.PolicyDocument{}
	}
	f.users[u.UID] = u
	return f.policyErr
}

func (f *fakeRGW) PutUserPolicy(_ context.Context, u storage.User) error {
	f.call("PutUserPolicy")
	if f.policyErr != nil {
		return f.policyErr
	}
	cur, ok := f.users[u.UID]
	if !ok {
		return errors.New("rgw PutUserPolicy: 404 NoSuchEntity")
	}
	cur.Policy = u.Policy
	f.users[u.UID] = cur
	return nil
}

func (f *fakeRGW) ListKeys(_ context.Context, uid string) ([]string, error) {
	f.call("ListKeys")
	var ids []string
	for _, k := range f.keys[uid] {
		ids = append(ids, k.AccessKeyID)
	}
	return ids, nil
}

func (f *fakeRGW) CreateKey(_ context.Context, uid string) (storage.AccessKey, error) {
	f.call("CreateKey")
	f.seq++
	k := storage.AccessKey{AccessKeyID: "AKID" + strings.Repeat("X", f.seq), SecretKey: "secret-" + uid}
	f.keys[uid] = append(f.keys[uid], k)
	return k, nil
}

func (f *fakeRGW) RemoveKey(_ context.Context, uid, id string) error {
	f.call("RemoveKey")
	f.keys[uid] = slices.DeleteFunc(f.keys[uid], func(k storage.AccessKey) bool { return k.AccessKeyID == id })
	return nil
}

// mutations returns the recorded calls that change RGW.
func (f *fakeRGW) mutations() []string {
	var out []string
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "Get") && !strings.HasPrefix(c, "List") {
			out = append(out, c)
		}
	}
	return out
}

// fakeStore is an in-memory OpenBao KV that records writes.
type fakeStore struct {
	secrets map[string]storage.Secret
	writes  []string
}

func (s *fakeStore) Read(_ context.Context, path string) (*storage.Secret, error) {
	v, ok := s.secrets[path]
	if !ok {
		return nil, nil
	}
	return &v, nil
}

func (s *fakeStore) Write(_ context.Context, path string, v storage.Secret) error {
	if s.secrets == nil {
		s.secrets = map[string]storage.Secret{}
	}
	s.secrets[path] = v
	s.writes = append(s.writes, path)
	return nil
}

func config(conformance bool) storage.Config {
	return storage.Config{
		IssuerURL:          issuer,
		RetentionDays:      1095,
		MaxAgeDays:         30,
		ConformanceEnabled: conformance,
		Now:                func() time.Time { return now },
	}
}

func run(t *testing.T, cfg storage.Config, rgw *fakeRGW, store *fakeStore) storage.Result {
	t.Helper()
	res, err := storage.Run(context.Background(), cfg, rgw, store)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return res
}

const arn = "arn:aws:s3:::"

// grants maps each resource of the Allow statements of doc to its sorted actions.
func grants(doc storage.PolicyDocument) map[string][]string {
	set := map[string]map[string]bool{}
	for _, st := range doc.Statement {
		if st.Effect != "Allow" {
			continue
		}
		for _, r := range st.Resource {
			if set[r] == nil {
				set[r] = map[string]bool{}
			}
			for _, a := range st.Action {
				set[r][a] = true
			}
		}
	}
	out := map[string][]string{}
	for r, as := range set {
		out[r] = slices.Sorted(maps.Keys(as))
	}
	return out
}

// resourcesWith returns the sorted resources on which doc allows action.
func resourcesWith(doc storage.PolicyDocument, action string) []string {
	var out []string
	for r, as := range grants(doc) {
		if slices.Contains(as, action) {
			out = append(out, r)
		}
	}
	sort.Strings(out)
	return out
}

func hasDeny(doc storage.PolicyDocument) bool {
	for _, st := range doc.Statement {
		if st.Effect != "Allow" {
			return true
		}
	}
	return false
}

// conditionValues returns every value of every condition of the trust policy.
func conditionValues(doc storage.PolicyDocument) []string {
	var out []string
	for _, st := range doc.Statement {
		for _, kv := range st.Condition {
			for _, vs := range kv {
				out = append(out, vs...)
			}
		}
	}
	return out
}

func sorted(s ...string) []string {
	s = slices.Clone(s)
	sort.Strings(s)
	return s
}

func TestBucketsAndProvider(t *testing.T) {
	rgw, store := newRGW(), &fakeStore{}
	run(t, config(false), rgw, store)

	for _, name := range []string{"officina-evidence", "officina-audit"} {
		b, ok := rgw.buckets[name]
		if !ok {
			t.Fatalf("bucket %s not created", name)
		}
		if !b.ObjectLock || !b.Versioning {
			t.Errorf("%s: object lock %v, versioning %v; want both", name, b.ObjectLock, b.Versioning)
		}
		if b.DefaultRetention == nil || b.DefaultRetention.Mode != "COMPLIANCE" || b.DefaultRetention.Days != 1095 {
			t.Errorf("%s: default retention %+v; want COMPLIANCE for 1095 days", name, b.DefaultRetention)
		}
	}
	art, ok := rgw.buckets[storage.ArtifactsBucket]
	if !ok || !art.Versioning || art.ObjectLock || art.DefaultRetention != nil {
		t.Errorf("%s: %+v; want versioned without object lock", storage.ArtifactsBucket, art)
	}

	if len(rgw.providers) != 1 {
		t.Fatalf("OIDC providers: %+v; want the service-account issuer once", rgw.providers)
	}
	p := rgw.providers[0]
	if p.URL != issuer || !slices.Contains(p.ClientIDs, audience) {
		t.Errorf("OIDC provider %+v; want %s with client %s", p, issuer, audience)
	}
}

func TestRetentionFollowsConfiguration(t *testing.T) {
	rgw := newRGW()
	cfg := config(false)
	cfg.RetentionDays = 365
	run(t, cfg, rgw, &fakeStore{})
	if r := rgw.buckets["officina-evidence"].DefaultRetention; r == nil || r.Days != 365 {
		t.Errorf("retention %+v; want 365 days", r)
	}
}

func TestRoles(t *testing.T) {
	for _, conformance := range []bool{false, true} {
		rgw := newRGW()
		run(t, config(conformance), rgw, &fakeStore{})

		want := sorted("argo-artifacts-rw", "evidence-writer", "export-reader", "worm-probe") //nolint:misspell // fixed role name
		if conformance {
			want = sorted(append(want, "conformance-writer")...)
		}
		if got := slices.Sorted(maps.Keys(rgw.roles)); !slices.Equal(got, want) {
			t.Fatalf("conformance %v: roles %v; want %v", conformance, got, want)
		}

		subjects := map[string]string{
			"argo-artifacts-rw":  "system:serviceaccount:officina-workflows:", //nolint:misspell // fixed role name
			"evidence-writer":    deployer,
			"export-reader":      deployer,
			"worm-probe":         deployer,
			"conformance-writer": "system:serviceaccount:officina-conformance:officina-conformance",
		}
		for name, r := range rgw.roles {
			// The gateway refuses a role whose maximum session is not
			// between one and twelve hours. No role needs more than the
			// shortest maximum; whoever assumes a role asks for a shorter
			// session where it matters.
			if r.MaxSessionDuration < 3600 || r.MaxSessionDuration > 43200 {
				t.Errorf("%s: maximum session %d s is outside the 3600 to 43200 s the gateway accepts", name, r.MaxSessionDuration)
			}
			if r.MaxSessionDuration != 3600 {
				t.Errorf("%s: maximum session %d s; want 3600 s", name, r.MaxSessionDuration)
			}
			if hasDeny(r.Policy) {
				t.Errorf("%s: unexpected non-Allow statement", name)
			}
			var assume bool
			for _, st := range r.Trust.Statement {
				assume = assume || slices.Contains(st.Action, "sts:AssumeRoleWithWebIdentity")
			}
			if !assume {
				t.Errorf("%s: trust policy does not allow sts:AssumeRoleWithWebIdentity", name)
			}
			vals := conditionValues(r.Trust)
			if !slices.Contains(vals, audience) {
				t.Errorf("%s: trust condition %v lacks audience %s", name, vals, audience)
			}
			if !slices.ContainsFunc(vals, func(v string) bool { return strings.HasPrefix(v, subjects[name]) }) {
				t.Errorf("%s: trust condition %v lacks subject %s", name, vals, subjects[name])
			}
		}
	}
}

func TestRetentionRightsOnExactlyWrittenPrefixes(t *testing.T) {
	rgw := newRGW()
	run(t, config(true), rgw, &fakeStore{})

	want := map[string][]string{
		"evidence-writer":    sorted(arn+"officina-evidence/records/*", arn+"officina-evidence/smoke/*", arn+"officina-audit/audit/deployer/*"),
		"conformance-writer": {arn + "officina-evidence/conformance/*"},
		"argo-artifacts-rw":  nil, //nolint:misspell // fixed role name
		"export-reader":      nil,
	}
	for name, w := range want {
		if got := resourcesWith(rgw.roles[name].Policy, "s3:PutObjectRetention"); !slices.Equal(got, w) {
			t.Errorf("%s: PutObjectRetention on %v; want %v", name, got, w)
		}
	}
	ew := rgw.roles["evidence-writer"].Policy
	if got := resourcesWith(ew, "s3:PutObject"); !slices.Equal(got, want["evidence-writer"]) {
		t.Errorf("evidence-writer: PutObject on %v; want %v", got, want["evidence-writer"])
	}
	for _, a := range []string{"s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"} {
		for _, name := range []string{"evidence-writer", "export-reader", "conformance-writer"} {
			if got := resourcesWith(rgw.roles[name].Policy, a); len(got) > 0 {
				t.Errorf("%s: %s on %v; want none", name, a, got)
			}
		}
	}
}

func TestWormProbeRights(t *testing.T) {
	rgw := newRGW()
	run(t, config(false), rgw, &fakeStore{})

	writes := sorted("s3:BypassGovernanceRetention", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObject", "s3:PutObjectRetention")
	reads := sorted("s3:GetObject", "s3:GetObjectRetention", "s3:GetObjectVersion")
	want := map[string][]string{
		arn + "officina-evidence/smoke/*":   writes,
		arn + "officina-evidence/records/*": writes,
		arn + "officina-audit/audit/*":      writes,
		arn + "officina-evidence/*":         reads,
		arn + "officina-audit/*":            reads,
		arn + "officina-evidence":           {"s3:ListBucketVersions"},
		arn + "officina-audit":              {"s3:ListBucketVersions"},
	}
	got := grants(rgw.roles["worm-probe"].Policy)
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("worm-probe grants\n got %v\nwant %v", got, want)
	}
}

func TestCollectorUserAndFirstKey(t *testing.T) {
	rgw, store := newRGW(), &fakeStore{}
	run(t, config(false), rgw, store)

	u, ok := rgw.users[collectorUID]
	if !ok {
		t.Fatalf("static user %s not created", collectorUID)
	}
	g := grants(u.Policy)
	if len(g) == 0 {
		t.Fatalf("%s: no permissions", collectorUID)
	}
	for r, as := range g {
		if r != arn+"officina-audit" && !strings.HasPrefix(r, arn+"officina-audit/") {
			t.Errorf("%s: grant on %s outside officina-audit", collectorUID, r)
		}
		if !slices.Equal(as, []string{"s3:PutObject"}) {
			t.Errorf("%s: actions %v on %s; want only s3:PutObject", collectorUID, as, r)
		}
	}
	if n := len(rgw.keys[collectorUID]); n != 1 {
		t.Fatalf("%s: %d keys; want 1", collectorUID, n)
	}
	sec, ok := store.secrets[collectorPath]
	if !ok {
		t.Fatalf("no key written to %s", collectorPath)
	}
	k := rgw.keys[collectorUID][0]
	if sec.Data["accessKeyId"] != k.AccessKeyID || sec.Data["secretAccessKey"] != k.SecretKey {
		t.Errorf("%s holds %v; want the created key", collectorPath, sec.Data)
	}
	if sec.Metadata["rotatedAt"] != now.Format(time.RFC3339) {
		t.Errorf("rotatedAt %q; want %q", sec.Metadata["rotatedAt"], now.Format(time.RFC3339))
	}
}

func TestSecondRunChangesNothing(t *testing.T) {
	rgw, store := newRGW(), &fakeStore{}
	if res := run(t, config(true), rgw, store); res.Changes == 0 {
		t.Fatal("first run reported no changes")
	}
	rgw.calls, store.writes = nil, nil
	if res := run(t, config(true), rgw, store); res.Changes != 0 {
		t.Errorf("second run: changes %d; want 0", res.Changes)
	}
	if m := rgw.mutations(); len(m) != 0 {
		t.Errorf("second run changed RGW: %v", m)
	}
	if len(store.writes) != 0 {
		t.Errorf("second run wrote to OpenBao: %v", store.writes)
	}
}

func TestOldKeysAreNeverRotated(t *testing.T) {
	rgw, store := newRGW(), &fakeStore{}
	run(t, config(false), rgw, store)
	if _, ok := store.secrets[collectorPath]; !ok || len(rgw.keys[collectorUID]) != 1 {
		t.Fatalf("first run created no collector key")
	}
	old := now.AddDate(0, 0, -400).Format(time.RFC3339)
	for p, s := range store.secrets {
		s.Metadata = map[string]string{"rotatedAt": old}
		store.secrets[p] = s
	}
	before := slices.Clone(rgw.keys[collectorUID])
	rgw.calls, store.writes = nil, nil

	if res := run(t, config(false), rgw, store); res.Changes != 0 {
		t.Errorf("changes %d with keys far beyond the maximum age; want 0", res.Changes)
	}
	for _, c := range rgw.calls {
		if c == "CreateKey" || c == "RemoveKey" || c == "ListKeys" {
			t.Errorf("RGW key API called: %s", c)
		}
	}
	if !slices.Equal(rgw.keys[collectorUID], before) || len(store.writes) != 0 {
		t.Errorf("existing key replaced: keys %v, OpenBao writes %v", rgw.keys[collectorUID], store.writes)
	}
}

func TestMissingKeyInOpenBaoCreatesFirstKey(t *testing.T) {
	rgw, store := newRGW(), &fakeStore{}
	rgw.users[collectorUID] = storage.User{UID: collectorUID}
	run(t, config(false), rgw, store)
	if n := len(rgw.keys[collectorUID]); n != 1 {
		t.Errorf("%d keys; want a first key for the existing user", n)
	}
	if _, ok := store.secrets[collectorPath]; !ok {
		t.Errorf("no key written to %s", collectorPath)
	}
}

// collectorPolicy returns the inline policy a first run gives the collector.
func collectorPolicy(t *testing.T) storage.PolicyDocument {
	t.Helper()
	rgw := newRGW()
	run(t, config(false), rgw, &fakeStore{})
	p := rgw.users[collectorUID].Policy
	if len(p.Statement) == 0 {
		t.Fatalf("%s: a first run wrote no policy", collectorUID)
	}
	return p
}

// existingCollector returns a gateway and a secret store after a first run,
// with the collector's policy replaced.
func existingCollector(t *testing.T, policy storage.PolicyDocument) (*fakeRGW, *fakeStore) {
	t.Helper()
	rgw, store := newRGW(), &fakeStore{}
	run(t, config(false), rgw, store)
	u := rgw.users[collectorUID]
	u.Policy = policy
	rgw.users[collectorUID] = u
	rgw.calls, store.writes = nil, nil
	return rgw, store
}

// A run that created the user and then failed to write its policy leaves a
// user that the gateway denies everything. Every run converges the policy
// of an existing user, as it does for a role: a missing or different policy
// is written again, and nothing else of the user is touched.
func TestExistingUserPolicyIsRepaired(t *testing.T) {
	want := collectorPolicy(t)
	other := storage.PolicyDocument{Version: "2012-10-17", Statement: []storage.Statement{
		{Effect: "Allow", Action: []string{"s3:GetObject"}, Resource: []string{arn + "officina-audit/*"}},
	}}
	for name, start := range map[string]storage.PolicyDocument{"missing": {}, "different": other} {
		t.Run(name, func(t *testing.T) {
			rgw, store := existingCollector(t, start)
			res := run(t, config(false), rgw, store)
			if got := rgw.users[collectorUID].Policy; !reflect.DeepEqual(got, want) {
				t.Errorf("policy after the run\n got %+v\nwant %+v", got, want)
			}
			if m := rgw.mutations(); !slices.Equal(m, []string{"PutUserPolicy"}) {
				t.Errorf("changing calls %v; want only PutUserPolicy", m)
			}
			if res.Changes != 1 {
				t.Errorf("changes %d; want 1 for the repaired policy", res.Changes)
			}
			if len(store.writes) != 0 || len(rgw.keys[collectorUID]) != 1 {
				t.Errorf("the key was touched: OpenBao writes %v, keys %v", store.writes, rgw.keys[collectorUID])
			}

			rgw.calls = nil
			if res := run(t, config(false), rgw, store); res.Changes != 0 || len(rgw.mutations()) != 0 {
				t.Errorf("run after the repair: changes %d, changing calls %v; want none", res.Changes, rgw.mutations())
			}
		})
	}
}

// A user whose policy could not be written is not done: the run fails, on
// the run that creates the user and on a run that repairs it, and it issues
// no key for a user that may do nothing.
func TestUserPolicyWriteFailureFailsTheRun(t *testing.T) {
	refused := errors.New("rgw PutUserPolicy: 403 AccessDenied")

	t.Run("new user", func(t *testing.T) {
		rgw, store := newRGW(), &fakeStore{}
		rgw.policyErr = refused
		if _, err := storage.Run(context.Background(), config(false), rgw, store); !errors.Is(err, refused) {
			t.Fatalf("run: %v; want the refused policy write", err)
		}
		if _, ok := store.secrets[collectorPath]; ok || len(rgw.keys[collectorUID]) != 0 {
			t.Errorf("a key was issued for a user without its policy")
		}

		// The next run finds the user without its policy and still fails.
		if _, err := storage.Run(context.Background(), config(false), rgw, store); !errors.Is(err, refused) {
			t.Fatalf("second run: %v; want the refused policy write", err)
		}
		if _, ok := store.secrets[collectorPath]; ok || len(rgw.keys[collectorUID]) != 0 {
			t.Errorf("the second run issued a key for a user without its policy")
		}

		// Once the gateway accepts the policy, a run completes the user.
		rgw.policyErr = nil
		run(t, config(false), rgw, store)
		if got := rgw.users[collectorUID].Policy; !reflect.DeepEqual(got, collectorPolicy(t)) {
			t.Errorf("policy after the gateway accepts it: %+v", got)
		}
		if _, ok := store.secrets[collectorPath]; !ok || len(rgw.keys[collectorUID]) != 1 {
			t.Errorf("no first key after the policy was written")
		}
	})

	t.Run("existing user", func(t *testing.T) {
		rgw, store := existingCollector(t, storage.PolicyDocument{})
		rgw.policyErr = refused
		res, err := storage.Run(context.Background(), config(false), rgw, store)
		if !errors.Is(err, refused) {
			t.Fatalf("run: %v; want the refused policy write", err)
		}
		if res.Changes != 0 {
			t.Errorf("changes %d; a policy that was not written is not a change", res.Changes)
		}
	})
}

// A user that already holds the expected policy is read and left alone.
func TestExistingCorrectUserPolicyIsLeftUnchanged(t *testing.T) {
	rgw, store := existingCollector(t, collectorPolicy(t))
	res := run(t, config(false), rgw, store)
	if res.Changes != 0 || len(rgw.mutations()) != 0 || len(store.writes) != 0 {
		t.Errorf("changes %d, changing calls %v, OpenBao writes %v; want none", res.Changes, rgw.mutations(), store.writes)
	}
	if !slices.Contains(rgw.calls, "GetUser") {
		t.Errorf("the user was not read: %v", rgw.calls)
	}
}
