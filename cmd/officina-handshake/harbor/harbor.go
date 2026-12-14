// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package harbor is the handshake's configuration of the image registry:
// single sign-on through realm officina limited to the platform groups,
// project membership per the platform roles, one system robot account per
// CI identity, and the local admin password, which is rotated at the end of
// every run that used it and issued once for break-glass use.
package harbor

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// Secret store paths.
const (
	AdminPath       = "kv/officina/harbor/admin"   //nolint:gosec // a secret store path, not a credential
	RobotPathPrefix = "kv/officina/harbor/robots/" //nolint:gosec // a secret store path, not a credential
	clientPath      = "kv/officina/sso/harbor"     //nolint:gosec // a secret store path, not a credential
	robotPrefix     = "robot$officina-ci-"         //nolint:gosec // a robot name prefix
	adminUser       = "admin"
	robotDays       = 7
	robotMinLeft    = 3 * 24 * time.Hour
	passwordLength  = 64
	passwordLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

// AppliedMetadataKey is the custom metadata key of the OIDC client secret's
// entry holding the fingerprint of the secret last set in the registry,
// whose API never returns it.
const AppliedMetadataKey = "appliedToHarbor"

// projects are the registry projects the deployer created at stage 3.
var projects = []string{"officina-mirror", "officina-integration"}

// membership is the role of each platform group per project.
var membership = map[string]map[string]string{
	"officina-mirror": {
		"officina-tenant-admin": "guest", "officina-developer": "guest", "officina-sim-engineer": "guest",
		"officina-viewer": "limitedGuest", "officina-auditor": "limitedGuest",
	},
	"officina-integration": {
		"officina-tenant-admin": "guest", "officina-integrator": "developer",
		"officina-viewer": "limitedGuest", "officina-auditor": "limitedGuest",
	},
}

// OIDCConfig is the registry's OIDC authentication setting.
type OIDCConfig struct {
	Endpoint, ClientID, ClientSecret, Scope, GroupsClaim, AdminGroup, GroupFilter string
	VerifyCert                                                                    bool
}

// Member is a group's role in a project.
type Member struct{ Group, Role string }

// Permission is a robot's access to one project.
type Permission struct {
	Project string
	Access  []string
}

// Robot is a system robot account.
type Robot struct {
	ID          int64
	Name, Level string
	ExpiresAt   time.Time
	Permissions []Permission
}

// ProjectAccess is one project of a CI identity.
type ProjectAccess struct{ Project, Access string }

// Identity is one entry of ci.identities[].
type Identity struct {
	Name, Namespace string
	Projects        []ProjectAccess
}

// API is the part of the registry API the job uses, logged in as admin.
type API interface {
	OIDCConfig(ctx context.Context) (*OIDCConfig, error)
	SetOIDCConfig(ctx context.Context, c OIDCConfig) error
	Projects(ctx context.Context) ([]string, error)
	Members(ctx context.Context, project string) ([]Member, error)
	SetMember(ctx context.Context, project string, m Member) error
	RemoveMember(ctx context.Context, project, group string) error
	Robots(ctx context.Context) ([]Robot, error)
	CreateRobot(ctx context.Context, r Robot, durationDays int) (Robot, string, error)
	RefreshRobot(ctx context.Context, id int64, durationDays int) (Robot, string, error)
	DeleteRobot(ctx context.Context, id int64) error
	SetAdminPassword(ctx context.Context, password string) error
	OIDCUsers(ctx context.Context) ([]string, error)
	// AuditForwarding returns the syslog endpoint the registry forwards its
	// audit log to and whether it keeps its database copy.
	AuditForwarding(ctx context.Context) (endpoint string, keepDatabase bool, err error)
	// SetAuditForwarding forwards the audit log to endpoint and keeps the
	// database copy.
	SetAuditForwarding(ctx context.Context, endpoint string) error
	// AdminLogins returns the times of the logins with the local admin
	// account in the registry's database copy of its audit log.
	AdminLogins(ctx context.Context) ([]time.Time, error)
}

// Connector logs in to the registry.
type Connector interface {
	Login(ctx context.Context, username, password string) (API, error)
}

// Store is the secret store.
type Store interface {
	Read(ctx context.Context, path string) (*storage.Secret, error)
	Write(ctx context.Context, path string, s storage.Secret) error
	Delete(ctx context.Context, path string) error
	storage.MetadataWriter
}

// Config is the input of one run.
type Config struct {
	Zone       string
	Identities []Identity
	// AuditEndpoint is the audit collector's syslog input (host:port) the
	// registry forwards its audit log to; empty leaves the setting alone.
	AuditEndpoint string
	Now           func() time.Time
	Log           io.Writer
}

// AuditForwardingSetting names the registry's audit log forwarding in a
// job summary.
const AuditForwardingSetting = "audit-log-forwarding"

// Result is the outcome of one run. The closing admin rotation is not a
// change of the registry's configuration and is not counted.
type Result struct {
	Changes int
	Changed []string
	// Summary lists the changed objects by stable name.
	Summary summary.Summary
}

func (r *Result) add(kind, name, action string) {
	r.Changes++
	r.Changed = append(r.Changed, summary.Object{Kind: kind, Name: name, Action: action}.String())
	r.Summary.Add(kind, name, action)
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c Config) logf(format string, args ...any) {
	if c.Log != nil {
		_, _ = fmt.Fprintf(c.Log, format+"\n", args...)
	}
}

// newPassword returns a random password of passwordLength letters and digits.
func newPassword() (string, error) {
	b := make([]byte, passwordLength)
	max := big.NewInt(int64(len(passwordLetters)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = passwordLetters[n.Int64()]
	}
	return string(b), nil
}

// SessionsMetadataKey is the custom metadata key of the admin password's
// entry that lists the start of the handshake's own admin sessions (Unix
// seconds, comma-separated, newest last), so that the break-glass alerts
// leave them out. Earlier versions wrote RFC 3339 times, which are still
// read.
const SessionsMetadataKey = "handshakeSessions"

// ReconciledMetadataKey is the custom metadata key of the admin password's
// entry that holds the start of the last reconciliation of the registry's
// admin logins (RFC 3339).
const ReconciledMetadataKey = "reconciledAt"

// LoginLookback is how far back the break-glass reconciliation reads
// logins at most: the first reconciliation, and one after a longer pause,
// read the logins of this period.
const LoginLookback = 7 * 24 * time.Hour

const (
	sessionWindow = time.Minute
	// sessionRetention is how long a session stays recorded. A session is
	// compared with a login in two places: when the login's record arrives
	// (seconds to minutes after the login) and in the reconciliation, which
	// reads no login older than LoginLookback. Nothing compares an older
	// session.
	sessionRetention = LoginLookback + sessionWindow
)

// HandshakeSessions returns the recorded handshake sessions.
func HandshakeSessions(md map[string]string) []time.Time {
	var out []time.Time
	for _, s := range strings.Split(md[SessionsMetadataKey], ",") {
		s = strings.TrimSpace(s)
		if sec, err := strconv.ParseInt(s, 10, 64); err == nil && sec > 0 {
			out = append(out, time.Unix(sec, 0).UTC())
		} else if t, err := time.Parse(time.RFC3339, s); err == nil {
			out = append(out, t)
		}
	}
	return out
}

// recordSession returns the session list with a session at now added: the
// sessions older than sessionRetention leave, and then the oldest ones
// until the list fits in one custom metadata value of the secret store
// (46 sessions). The list is short because only the sessions since the last
// reconciliation are needed; when more sessions than fit happen without a
// reconciliation, the next one reports the logins of the dropped sessions
// as break-glass logins, which errs on the side of an alert.
func recordSession(recorded []time.Time, now time.Time) string {
	var list []string
	for _, t := range append(recorded, now) {
		if now.Sub(t) <= sessionRetention {
			list = append(list, strconv.FormatInt(t.Unix(), 10))
		}
	}
	for len(strings.Join(list, ",")) > storage.MaxMetadataValueLength {
		list = list[1:]
	}
	return strings.Join(list, ",")
}

// IsHandshakeSession reports whether an admin login at t is one of the
// handshake's own sessions (within a minute of a recorded start).
func IsHandshakeSession(md map[string]string, t time.Time) bool {
	for _, s := range HandshakeSessions(md) {
		if d := t.Sub(s); d < sessionWindow && d > -sessionWindow {
			return true
		}
	}
	return false
}

// session records the session in the admin password's metadata, then logs
// in as admin with the password in the secret store. The list it writes is
// shortened first, so a list that is full, or longer than the secret store
// accepts, never blocks a session.
func session(ctx context.Context, cfg Config, conn Connector, store Store) (API, error) {
	s, err := store.Read(ctx, AdminPath)
	if err != nil {
		return nil, err
	}
	if s == nil || s.Data["password"] == "" {
		return nil, fmt.Errorf("no admin password at %s", AdminPath)
	}
	md := make(map[string]string, len(s.Metadata)+1)
	for k, v := range s.Metadata {
		md[k] = v
	}
	md[SessionsMetadataKey] = recordSession(HandshakeSessions(s.Metadata), cfg.now().UTC())
	if err := storage.CheckMetadata(AdminPath, md); err != nil {
		return nil, fmt.Errorf("record the admin session: %w", err)
	}
	if err := store.WriteMetadata(ctx, AdminPath, md); err != nil {
		return nil, fmt.Errorf("record the admin session: %w", err)
	}
	return conn.Login(ctx, adminUser, s.Data["password"])
}

// setAdmin sets a fresh admin password and stores it with rotatedAt,
// keeping the entry's other custom metadata (the recorded sessions, the
// last issue and the last reconciliation). The metadata is checked before
// the registry's password changes: a password whose entry the secret store
// would refuse is never set.
func setAdmin(ctx context.Context, cfg Config, api API, store Store) (string, error) {
	pw, err := newPassword()
	if err != nil {
		return "", err
	}
	md := map[string]string{}
	if cur, err := store.Read(ctx, AdminPath); err == nil && cur != nil {
		for k, v := range cur.Metadata {
			md[k] = v
		}
	}
	md["rotatedAt"] = cfg.now().UTC().Format(time.RFC3339)
	if err := storage.CheckMetadata(AdminPath, md); err != nil {
		return "", fmt.Errorf("rotate the admin password: %w", err)
	}
	if err := api.SetAdminPassword(ctx, pw); err != nil {
		return "", fmt.Errorf("rotate the admin password: %w", err)
	}
	if err := store.Write(ctx, AdminPath, storage.Secret{Data: map[string]string{"password": pw}, Metadata: md}); err != nil {
		return "", fmt.Errorf("store the admin password: %w", err)
	}
	return pw, nil
}

// Run configures the registry and ends by rotating the admin password it
// used.
func Run(ctx context.Context, cfg Config, conn Connector, store Store) (Result, error) {
	var res Result
	api, err := session(ctx, cfg, conn, store)
	if err != nil {
		return res, err
	}
	if err := oidc(ctx, cfg, api, store, &res); err != nil {
		return res, err
	}
	if err := members(ctx, api, &res); err != nil {
		return res, err
	}
	if err := auditForwarding(ctx, cfg, api, &res); err != nil {
		return res, err
	}
	if err := robots(ctx, cfg, api, store, &res, true); err != nil {
		return res, err
	}
	if _, err := setAdmin(ctx, cfg, api, store); err != nil {
		return res, err
	}
	cfg.logf("harbor: %d change(s); admin password rotated", res.Changes)
	return res, nil
}

// RotateRobots rotates the robots that are due and, as every run that used
// the admin password, ends by rotating it.
func RotateRobots(ctx context.Context, cfg Config, conn Connector, store Store) (Result, error) {
	var res Result
	api, err := session(ctx, cfg, conn, store)
	if err != nil {
		return res, err
	}
	if err := robots(ctx, cfg, api, store, &res, false); err != nil {
		return res, err
	}
	if _, err := setAdmin(ctx, cfg, api, store); err != nil {
		return res, err
	}
	return res, nil
}

// loginsSince is the time from which the reconciliation reads the
// registry's admin logins: a minute before the last reconciliation
// (ReconciledMetadataKey), and LoginLookback before now at most and when
// there was none. The recorded sessions cover this period.
func loginsSince(md map[string]string, now time.Time) time.Time {
	since := now.Add(-LoginLookback)
	if t, err := time.Parse(time.RFC3339, md[ReconciledMetadataKey]); err == nil && t.Add(-sessionWindow).After(since) {
		since = t.Add(-sessionWindow)
	}
	return since
}

// AdminLogins returns the logins with the local admin account since the
// last reconciliation (see loginsSince) that the registry's database copy
// of its audit log holds, for the break-glass reconciliation. Like every
// run that used the admin password, it ends by rotating it. The caller
// records a successful reconciliation under ReconciledMetadataKey.
func AdminLogins(ctx context.Context, cfg Config, conn Connector, store Store) ([]time.Time, error) {
	var since time.Time
	if s, err := store.Read(ctx, AdminPath); err == nil && s != nil {
		since = loginsSince(s.Metadata, cfg.now())
	}
	api, err := session(ctx, cfg, conn, store)
	if err != nil {
		return nil, err
	}
	all, err := api.AdminLogins(ctx)
	if _, rerr := setAdmin(ctx, cfg, api, store); rerr != nil && err == nil {
		err = rerr
	}
	// The handshake's own sessions, this one included, are no break-glass
	// use.
	var md map[string]string
	if cur, rerr := store.Read(ctx, AdminPath); rerr == nil && cur != nil {
		md = cur.Metadata
	}
	var logins []time.Time
	for _, t := range all {
		if !t.Before(since) && !IsHandshakeSession(md, t) {
			logins = append(logins, t)
		}
	}
	return logins, err
}

// RotateAdmin replaces the admin password (after a break-glass login, and
// once at the end of the install).
func RotateAdmin(ctx context.Context, cfg Config, conn Connector, store Store) (Result, error) {
	api, err := session(ctx, cfg, conn, store)
	if err != nil {
		return Result{}, err
	}
	if _, err := setAdmin(ctx, cfg, api, store); err != nil {
		return Result{}, err
	}
	cfg.logf("harbor: admin password rotated")
	return Result{Changes: 1, Changed: []string{"admin password"}}, nil
}

// ApplyClientSecret sets the OIDC client secret the secret store holds
// (after a rotation renewed it) and, as every run that used the admin
// password, ends by rotating it.
func ApplyClientSecret(ctx context.Context, cfg Config, conn Connector, store Store) error {
	api, err := session(ctx, cfg, conn, store)
	if err != nil {
		return err
	}
	var res Result
	if err := oidc(ctx, cfg, api, store, &res); err != nil {
		return err
	}
	_, err = setAdmin(ctx, cfg, api, store)
	return err
}

// IssueAdmin sets a fresh admin password for break-glass use and writes it
// once to the hand-over writer, never to the log.
func IssueAdmin(ctx context.Context, cfg Config, conn Connector, store Store, handover io.Writer) error {
	api, err := session(ctx, cfg, conn, store)
	if err != nil {
		return err
	}
	pw, err := setAdmin(ctx, cfg, api, store)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(handover, pw); err != nil {
		return err
	}
	cfg.logf("harbor: admin password issued for break-glass use")
	return nil
}

func oidc(ctx context.Context, cfg Config, api API, store Store, res *Result) error {
	sec, err := store.Read(ctx, clientPath)
	if err != nil {
		return err
	}
	if sec == nil || sec.Data["clientSecret"] == "" {
		return fmt.Errorf("no client secret at %s yet; the sso job writes it", clientPath)
	}
	want := OIDCConfig{
		Endpoint: "https://keycloak." + cfg.Zone + "/realms/officina", ClientID: "harbor",
		ClientSecret: sec.Data["clientSecret"], Scope: "openid,profile,email,groups",
		GroupsClaim: "groups", AdminGroup: "officina-admin", GroupFilter: "^officina-", VerifyCert: true,
	}
	got, err := api.OIDCConfig(ctx)
	if err != nil {
		return err
	}
	// The registry's API never returns the client secret: the marker next
	// to the secret tells whether the registry holds the current value.
	applied := sec.Metadata[AppliedMetadataKey] == storage.Fingerprint(want.ClientSecret)
	if got != nil {
		g := *got
		if g.ClientSecret == "" && applied {
			g.ClientSecret = want.ClientSecret
		}
		if g == want {
			return nil
		}
	}
	if err := api.SetOIDCConfig(ctx, want); err != nil {
		return err
	}
	if err := storage.MarkApplied(ctx, store, clientPath, AppliedMetadataKey, *sec, want.ClientSecret); err != nil {
		return err
	}
	res.add(summary.Setting, "oidc", summary.Updated)
	return nil
}

// auditForwarding makes the registry forward its audit log, admin logins
// included, to the audit collector and keep its database copy, which the
// break-glass reconciliation compares after a collector outage.
func auditForwarding(ctx context.Context, cfg Config, api API, res *Result) error {
	if cfg.AuditEndpoint == "" {
		return nil
	}
	endpoint, keep, err := api.AuditForwarding(ctx)
	if err != nil {
		return err
	}
	if endpoint == cfg.AuditEndpoint && keep {
		return nil
	}
	if err := api.SetAuditForwarding(ctx, cfg.AuditEndpoint); err != nil {
		return err
	}
	res.add(summary.Setting, AuditForwardingSetting, summary.Updated)
	return nil
}

func members(ctx context.Context, api API, res *Result) error {
	for _, p := range projects {
		want := membership[p]
		have, err := api.Members(ctx, p)
		if err != nil {
			return err
		}
		current := map[string]string{}
		for _, m := range have {
			current[m.Group] = m.Role
		}
		groups := make([]string, 0, len(want))
		for g := range want {
			groups = append(groups, g)
		}
		sort.Strings(groups)
		for _, g := range groups {
			if current[g] == want[g] {
				continue
			}
			if err := api.SetMember(ctx, p, Member{Group: g, Role: want[g]}); err != nil {
				return err
			}
			res.add(summary.Member, p+"/"+g, summary.Updated)
		}
		for _, m := range have {
			if _, ok := want[m.Group]; ok {
				continue
			}
			if err := api.RemoveMember(ctx, p, m.Group); err != nil {
				return err
			}
			res.add(summary.Member, p+"/"+m.Group, summary.Deleted)
		}
	}
	return nil
}

func permissions(id Identity) []Permission {
	var out []Permission
	for _, p := range id.Projects {
		access := []string{"pull"}
		if p.Access == "push" {
			access = []string{"pull", "push"}
		}
		out = append(out, Permission{Project: p.Project, Access: access})
	}
	return out
}

// robots keeps one robot per CI identity: created when missing, its
// permissions corrected (all), rotated when less than three days remain or
// the copy in the secret store is missing or names another robot, and
// deleted when its identity is gone.
func robots(ctx context.Context, cfg Config, api API, store Store, res *Result, all bool) error {
	existing, err := api.Robots(ctx)
	if err != nil {
		return err
	}
	byName := map[string]Robot{}
	for _, r := range existing {
		if strings.HasPrefix(r.Name, robotPrefix) {
			byName[r.Name] = r
		}
	}
	wanted := map[string]bool{}
	for _, id := range cfg.Identities {
		name := robotPrefix + id.Name
		wanted[name] = true
		path := RobotPathPrefix + id.Name
		r, ok := byName[name]
		perms := permissions(id)
		var secret string
		switch {
		case !ok:
			if !all {
				continue
			}
			if r, secret, err = api.CreateRobot(ctx, Robot{Name: name, Level: "system", Permissions: perms}, robotDays); err != nil {
				return err
			}
			res.add(summary.Robot, name, summary.Created)
		case all && !reflect.DeepEqual(r.Permissions, perms):
			// A robot's permissions cannot be narrowed in place: replace it.
			if err := api.DeleteRobot(ctx, r.ID); err != nil {
				return err
			}
			if r, secret, err = api.CreateRobot(ctx, Robot{Name: name, Level: "system", Permissions: perms}, robotDays); err != nil {
				return err
			}
			res.add(summary.Robot, name, summary.Updated)
		default:
			copyOK, err := robotCopyMatches(ctx, store, path, r)
			if err != nil {
				return err
			}
			if copyOK && r.ExpiresAt.Sub(cfg.now()) >= robotMinLeft {
				continue
			}
			if r, secret, err = api.RefreshRobot(ctx, r.ID, robotDays); err != nil {
				return err
			}
			res.add(summary.Robot, name, summary.Rotated)
		}
		if err := store.Write(ctx, path, storage.Secret{
			Data:     map[string]string{"username": r.Name, "password": secret},
			Metadata: map[string]string{"rotatedAt": cfg.now().UTC().Format(time.RFC3339), "expiresAt": r.ExpiresAt.UTC().Format(time.RFC3339)},
		}); err != nil {
			return err
		}
	}
	if !all {
		return nil
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if wanted[n] {
			continue
		}
		if err := api.DeleteRobot(ctx, byName[n].ID); err != nil {
			return err
		}
		if err := store.Delete(ctx, RobotPathPrefix+strings.TrimPrefix(n, robotPrefix)); err != nil {
			return err
		}
		res.add(summary.Robot, n, summary.Deleted)
	}
	return nil
}

func robotCopyMatches(ctx context.Context, store Store, path string, r Robot) (bool, error) {
	s, err := store.Read(ctx, path)
	if err != nil {
		return false, err
	}
	return s != nil && s.Data["username"] == r.Name && s.Data["password"] != "", nil
}
