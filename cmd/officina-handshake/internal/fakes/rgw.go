// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package fakes holds in-memory stand-ins of the S3 store (Ceph RGW: S3,
// IAM and admin APIs) and of the secret store's KV engine, served over HTTP
// for the tests of officina-handshake.
package fakes

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// RGWBucket is a bucket of the fake RGW.
type RGWBucket struct {
	ObjectLock bool
	Versioning bool
	Mode       string
	Days       int
}

// RGWUser is a user of the fake RGW.
type RGWUser struct {
	DisplayName string
	Keys        [][2]string // access key, secret key
	Policy      string
}

// RGW is an in-memory RGW. Every request must carry a Signature Version 4
// Authorization header for AccessKey.
type RGW struct {
	AccessKey string

	mu        sync.Mutex
	Buckets   map[string]*RGWBucket
	Providers map[string][3][]string // ARN -> URL, client IDs, thumbprints
	Roles     map[string]map[string]string
	Users     map[string]*RGWUser
	// Mutations records every changing call.
	Mutations []string
	// Unsigned counts requests without a valid-looking signature.
	Unsigned int
	// FailOn makes the named operation fail with 500.
	FailOn string
	seq    int
}

// NewRGW returns an empty fake RGW for the access key.
func NewRGW(accessKey string) *RGW {
	return &RGW{AccessKey: accessKey, Buckets: map[string]*RGWBucket{}, Providers: map[string][3][]string{},
		Roles: map[string]map[string]string{}, Users: map[string]*RGWUser{}}
}

func (f *RGW) mutate(op string) { f.Mutations = append(f.Mutations, op) }

func xmlError(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, "<ErrorResponse><Error><Code>%s</Code></Error></ErrorResponse>", code)
}

// ServeHTTP implements http.Handler.
func (f *RGW) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+f.AccessKey+"/") || !strings.Contains(auth, "Signature=") || r.Header.Get("X-Amz-Date") == "" {
		f.Unsigned++
		xmlError(w, http.StatusForbidden, "SignatureDoesNotMatch")
		return
	}
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.URL.Path == "/admin/user":
		f.admin(w, r)
	case r.URL.Path == "/" && r.Method == http.MethodPost:
		form, _ := url.ParseQuery(string(body))
		f.iam(w, form)
	default:
		f.s3(w, r, body)
	}
}

func (f *RGW) s3(w http.ResponseWriter, r *http.Request, body []byte) {
	name := strings.Trim(r.URL.Path, "/")
	q := r.URL.Query()
	b := f.Buckets[name]
	if f.FailOn != "" && strings.HasPrefix(f.FailOn, "s3:") && strings.Contains(r.URL.RawQuery+r.Method, strings.TrimPrefix(f.FailOn, "s3:")) {
		xmlError(w, http.StatusInternalServerError, "InternalError")
		return
	}
	switch {
	case r.Method == http.MethodPut && len(q) == 0:
		if b != nil {
			xmlError(w, http.StatusConflict, "BucketAlreadyExists")
			return
		}
		f.Buckets[name] = &RGWBucket{ObjectLock: r.Header.Get("X-Amz-Bucket-Object-Lock-Enabled") == "true"}
		f.mutate("CreateBucket " + name)
	case b == nil:
		xmlError(w, http.StatusNotFound, "NoSuchBucket")
	case r.Method == http.MethodHead:
	case q.Has("versioning") && r.Method == http.MethodGet:
		st := ""
		if b.Versioning {
			st = "<Status>Enabled</Status>"
		}
		fmt.Fprintf(w, "<VersioningConfiguration>%s</VersioningConfiguration>", st)
	case q.Has("versioning"):
		b.Versioning = strings.Contains(string(body), "<Status>Enabled</Status>")
		f.mutate("PutBucketVersioning " + name)
	case q.Has("object-lock") && r.Method == http.MethodGet:
		if !b.ObjectLock {
			xmlError(w, http.StatusNotFound, "ObjectLockConfigurationNotFoundError")
			return
		}
		rule := ""
		if b.Mode != "" {
			rule = fmt.Sprintf("<Rule><DefaultRetention><Mode>%s</Mode><Days>%d</Days></DefaultRetention></Rule>", b.Mode, b.Days)
		}
		fmt.Fprintf(w, "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>%s</ObjectLockConfiguration>", rule)
	case q.Has("object-lock"):
		var c struct {
			Mode string `xml:"Rule>DefaultRetention>Mode"`
			Days int    `xml:"Rule>DefaultRetention>Days"`
		}
		if !b.ObjectLock || xml.Unmarshal(body, &c) != nil || r.Header.Get("Content-MD5") == "" {
			xmlError(w, http.StatusBadRequest, "InvalidRequest")
			return
		}
		b.Mode, b.Days = c.Mode, c.Days
		f.mutate("PutObjectLockConfiguration " + name)
	default:
		xmlError(w, http.StatusBadRequest, "InvalidRequest")
	}
}

func members(form url.Values, prefix string) []string {
	var out []string
	for i := 1; ; i++ {
		v := form.Get(fmt.Sprintf("%s.member.%d", prefix, i))
		if v == "" {
			return out
		}
		out = append(out, v)
	}
}

func list(tag string, vs []string) string {
	var b strings.Builder
	b.WriteString("<" + tag + ">")
	for _, v := range vs {
		b.WriteString("<member>" + html.EscapeString(v) + "</member>")
	}
	b.WriteString("</" + tag + ">")
	return b.String()
}

// The maximum session of a role, in seconds, that the gateway accepts: one
// to twelve hours, as in the IAM API. It answers any other value with 400
// InvalidInput.
const (
	MinRoleSession = 3600
	MaxRoleSession = 43200
)

func validMaxSession(v string) bool {
	n, err := strconv.Atoi(v)
	return err == nil && n >= MinRoleSession && n <= MaxRoleSession
}

func (f *RGW) iam(w http.ResponseWriter, form url.Values) {
	action := form.Get("Action")
	if action == f.FailOn {
		xmlError(w, http.StatusInternalServerError, "ServiceFailure")
		return
	}
	resp := func(inner string) {
		fmt.Fprintf(w, "<%sResponse><%sResult>%s</%sResult></%sResponse>", action, action, inner, action, action)
	}
	role := f.Roles[form.Get("RoleName")]
	switch action {
	case "ListOpenIDConnectProviders":
		var b strings.Builder
		arns := make([]string, 0, len(f.Providers))
		for arn := range f.Providers {
			arns = append(arns, arn)
		}
		slices.Sort(arns)
		for _, arn := range arns {
			b.WriteString("<member><Arn>" + arn + "</Arn></member>")
		}
		resp("<OpenIDConnectProviderList>" + b.String() + "</OpenIDConnectProviderList>")
	case "GetOpenIDConnectProvider":
		p, ok := f.Providers[form.Get("OpenIDConnectProviderArn")]
		if !ok {
			xmlError(w, http.StatusNotFound, "NoSuchEntity")
			return
		}
		resp("<Url>" + p[0][0] + "</Url>" + list("ClientIDList", p[1]) + list("ThumbprintList", p[2]))
	case "CreateOpenIDConnectProvider":
		u := form.Get("Url")
		arn := "arn:aws:iam:::oidc-provider/" + strings.TrimPrefix(u, "https://")
		f.Providers[arn] = [3][]string{{u}, members(form, "ClientIDList"), members(form, "ThumbprintList")}
		f.mutate(action)
		resp("<OpenIDConnectProviderArn>" + arn + "</OpenIDConnectProviderArn>")
	case "DeleteOpenIDConnectProvider":
		arn := form.Get("OpenIDConnectProviderArn")
		if _, ok := f.Providers[arn]; !ok {
			xmlError(w, http.StatusNotFound, "NoSuchEntity")
			return
		}
		delete(f.Providers, arn)
		f.mutate(action)
		resp("")
	case "GetRole":
		if role == nil {
			xmlError(w, http.StatusNotFound, "NoSuchEntity")
			return
		}
		resp("<Role><AssumeRolePolicyDocument>" + url.QueryEscape(role["trust"]) + "</AssumeRolePolicyDocument><MaxSessionDuration>" + role["session"] + "</MaxSessionDuration></Role>")
	case "GetRolePolicy":
		if role == nil || role["policy"] == "" {
			xmlError(w, http.StatusNotFound, "NoSuchEntity")
			return
		}
		resp("<PolicyDocument>" + html.EscapeString(role["policy"]) + "</PolicyDocument>")
	case "CreateRole":
		if !validMaxSession(form.Get("MaxSessionDuration")) {
			xmlError(w, http.StatusBadRequest, "InvalidInput")
			return
		}
		f.Roles[form.Get("RoleName")] = map[string]string{"trust": form.Get("AssumeRolePolicyDocument"), "session": form.Get("MaxSessionDuration")}
		f.mutate(action)
		resp("")
	case "PutRolePolicy", "UpdateAssumeRolePolicy", "UpdateRole":
		if role == nil {
			xmlError(w, http.StatusNotFound, "NoSuchEntity")
			return
		}
		switch action {
		case "PutRolePolicy":
			role["policy"] = form.Get("PolicyDocument")
		case "UpdateAssumeRolePolicy":
			role["trust"] = form.Get("PolicyDocument")
		default:
			if !validMaxSession(form.Get("MaxSessionDuration")) {
				xmlError(w, http.StatusBadRequest, "InvalidInput")
				return
			}
			role["session"] = form.Get("MaxSessionDuration")
		}
		f.mutate(action)
		resp("")
	case "GetUserPolicy":
		u := f.Users[form.Get("UserName")]
		if u == nil || u.Policy == "" {
			xmlError(w, http.StatusNotFound, "NoSuchEntity")
			return
		}
		resp("<PolicyDocument>" + url.QueryEscape(u.Policy) + "</PolicyDocument>")
	case "PutUserPolicy":
		u := f.Users[form.Get("UserName")]
		if u == nil {
			xmlError(w, http.StatusNotFound, "NoSuchEntity")
			return
		}
		u.Policy = form.Get("PolicyDocument")
		f.mutate(action)
		resp("")
	default:
		xmlError(w, http.StatusBadRequest, "InvalidAction")
	}
}

func (f *RGW) keys(uid string) []map[string]string {
	out := []map[string]string{}
	for _, k := range f.Users[uid].Keys {
		out = append(out, map[string]string{"user": uid, "access_key": k[0], "secret_key": k[1]})
	}
	return out
}

func (f *RGW) admin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	uid := q.Get("uid")
	u := f.Users[uid]
	jsonErr := func(status int, code string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"Code": %q}`, code)
	}
	switch {
	case r.Method == http.MethodGet:
		if u == nil {
			jsonErr(http.StatusNotFound, "NoSuchUser")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"user_id": uid, "display_name": u.DisplayName, "keys": f.keys(uid)})
	case r.Method == http.MethodPut && q.Has("key"):
		if u == nil {
			jsonErr(http.StatusNotFound, "NoSuchUser")
			return
		}
		if f.FailOn == "CreateKey" {
			jsonErr(http.StatusInternalServerError, "InternalError")
			return
		}
		f.seq++
		u.Keys = append(u.Keys, [2]string{fmt.Sprintf("AKIDFAKE%04d", f.seq), fmt.Sprintf("fake-secret-%04d", f.seq)})
		f.mutate("CreateKey " + uid)
		_ = json.NewEncoder(w).Encode(f.keys(uid))
	case r.Method == http.MethodPut:
		if u != nil {
			jsonErr(http.StatusConflict, "UserAlreadyExists")
			return
		}
		f.Users[uid] = &RGWUser{DisplayName: q.Get("display-name")}
		f.mutate("CreateUser " + uid)
		_ = json.NewEncoder(w).Encode(map[string]any{"user_id": uid, "keys": []any{}})
	case r.Method == http.MethodDelete && q.Has("key"):
		if u == nil {
			jsonErr(http.StatusNotFound, "NoSuchUser")
			return
		}
		u.Keys = slices.DeleteFunc(u.Keys, func(k [2]string) bool { return k[0] == q.Get("access-key") })
		f.mutate("RemoveKey " + uid)
	default:
		jsonErr(http.StatusBadRequest, "InvalidArgument")
	}
}
