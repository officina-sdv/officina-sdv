// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package fakes3 is an in-process S3 endpoint for tests (path-style requests).
// It records every request, keeps object versions, honours If-None-Match,
// Content-MD5 and x-amz-checksum-sha256, rejects a signed request that leaves
// the host, its Content-Type or an x-amz-* header unsigned, stores
// object-lock headers, refuses
// to overwrite or delete a version under COMPLIANCE retention, and lets a
// test refuse requests through a policy function or make the store
// unavailable.
package fakes3

import (
	"crypto/md5" //nolint:gosec // Content-MD5 is part of the S3 protocol
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Request is one recorded request.
type Request struct {
	Method    string
	Bucket    string
	Key       string
	Query     string
	Header    http.Header
	AccessKey string
	Body      []byte
	Status    int
}

// Object is one stored object version.
type Object struct {
	Bucket      string
	Key         string
	VersionID   string
	Body        []byte
	Header      http.Header
	LockMode    string
	RetainUntil time.Time
	Deleted     bool
}

// Server is the fake store.
type Server struct {
	*httptest.Server

	// Policy, when set, is called for every request before it is served; a
	// non-nil error answers 403 AccessDenied.
	Policy func(r Request) error
	// Now is the clock used for retention checks (time.Now when nil).
	Now func() time.Time

	mu          sync.Mutex
	buckets     map[string]bool
	objects     map[string][]*Object
	requests    []Request
	unavailable bool
	seq         int
	sts         STSFunc
	stsCalls    []STSCall
}

// New starts a fake store; it is closed when the test ends.
func New(t interface{ Cleanup(func()) }) *Server {
	s := &Server{buckets: map[string]bool{}, objects: map[string][]*Object{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// NewTLS starts a fake store that serves HTTPS with the given certificate;
// it is closed when the test ends.
func NewTLS(t interface{ Cleanup(func()) }, cert tls.Certificate) *Server {
	s := &Server{buckets: map[string]bool{}, objects: map[string][]*Object{}}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// CreateBucket adds a bucket.
func (s *Server) CreateBucket(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buckets[name] = true
}

// SetUnavailable makes every request fail with 503 while true.
func (s *Server) SetUnavailable(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unavailable = v
}

// Requests returns every recorded request in order.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.requests...)
}

// Writes returns the recorded requests that change the store (PUT, POST, DELETE).
func (s *Server) Writes() []Request {
	var out []Request
	for _, r := range s.Requests() {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			out = append(out, r)
		}
	}
	return out
}

// Latest returns the newest version of an object, or nil.
func (s *Server) Latest(bucket, key string) *Object {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.objects[bucket+"/"+key]
	if len(v) == 0 || v[len(v)-1].Deleted {
		return nil
	}
	o := *v[len(v)-1]
	return &o
}

// Keys returns the keys with a live latest version under prefix, sorted.
func (s *Server) Keys(bucket, prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id, v := range s.objects {
		b, k, _ := strings.Cut(id, "/")
		if b == bucket && strings.HasPrefix(k, prefix) && !v[len(v)-1].Deleted {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Put stores an object directly (test setup), without recording a request.
func (s *Server) Put(bucket, key string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buckets[bucket] = true
	s.store(&Object{Bucket: bucket, Key: key, Body: body, Header: http.Header{}})
}

func (s *Server) store(o *Object) {
	s.seq++
	o.VersionID = fmt.Sprintf("v%06d", s.seq)
	id := o.Bucket + "/" + o.Key
	s.objects[id] = append(s.objects[id], o)
}

var (
	credential    = regexp.MustCompile(`Credential=([^/]+)/`)
	signedHeaders = regexp.MustCompile(`SignedHeaders=([^,\s]+)`)
)

// signsRequiredHeaders applies the object gateway's Signature Version 4
// header rule to a signed request: the host, a Content-Type that is present
// and every x-amz-* header that is present must be signed, otherwise the
// signature is rejected. Unsigned requests are not checked.
func signsRequiredHeaders(hr *http.Request) bool {
	auth := hr.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		return true
	}
	signed := map[string]bool{}
	if m := signedHeaders.FindStringSubmatch(auth); m != nil {
		for _, h := range strings.Split(m[1], ";") {
			signed[h] = true
		}
	}
	if !signed["host"] {
		return false
	}
	for k := range hr.Header {
		lk := strings.ToLower(k)
		if (lk == "content-type" || strings.HasPrefix(lk, "x-amz-")) && !signed[lk] {
			return false
		}
	}
	return true
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) serve(w http.ResponseWriter, hr *http.Request) {
	body, _ := io.ReadAll(hr.Body)
	if s.serveSTS(w, hr, body) {
		return
	}
	path := strings.TrimPrefix(hr.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	req := Request{Method: hr.Method, Bucket: bucket, Key: key, Query: hr.URL.RawQuery, Header: hr.Header.Clone(), Body: body}
	if m := credential.FindStringSubmatch(hr.Header.Get("Authorization")); m != nil {
		req.AccessKey = m[1]
	}
	status := s.handle(w, hr, req)

	s.mu.Lock()
	req.Status = status
	s.requests = append(s.requests, req)
	s.mu.Unlock()
}

func (s *Server) handle(w http.ResponseWriter, hr *http.Request, req Request) int {
	s.mu.Lock()
	unavailable := s.unavailable
	policy := s.Policy
	s.mu.Unlock()
	if unavailable {
		return fail(w, http.StatusServiceUnavailable, "ServiceUnavailable")
	}
	if !signsRequiredHeaders(hr) {
		return fail(w, http.StatusForbidden, "AccessDenied")
	}
	if policy != nil {
		if err := policy(req); err != nil {
			return fail(w, http.StatusForbidden, "AccessDenied")
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.buckets[req.Bucket] {
		return fail(w, http.StatusNotFound, "NoSuchBucket")
	}
	id := req.Bucket + "/" + req.Key
	versions := s.objects[id]
	var latest *Object
	if len(versions) > 0 && !versions[len(versions)-1].Deleted {
		latest = versions[len(versions)-1]
	}

	if v := hr.URL.Query().Get("versionId"); v != "" && (hr.Method == http.MethodGet || hr.Method == http.MethodHead) {
		latest = nil
		for _, o := range versions {
			if o.VersionID == v && !o.Deleted {
				latest = o
			}
		}
	}
	switch {
	case req.Key == "" && hr.Method == http.MethodGet && hr.URL.Query().Has("versions"):
		return s.listVersions(w, req.Bucket, hr.URL.Query().Get("prefix"))
	case req.Key == "" && hr.Method == http.MethodGet:
		return s.list(w, req.Bucket, hr.URL.Query().Get("prefix"))
	case hr.Method == http.MethodPut:
		if hr.Header.Get("If-None-Match") == "*" && latest != nil {
			return fail(w, http.StatusPreconditionFailed, "PreconditionFailed")
		}
		if want := hr.Header.Get("Content-MD5"); want != "" {
			sum := md5.Sum(req.Body) //nolint:gosec // protocol checksum
			if base64.StdEncoding.EncodeToString(sum[:]) != want {
				return fail(w, http.StatusBadRequest, "BadDigest")
			}
		}
		if want := hr.Header.Get("X-Amz-Checksum-Sha256"); want != "" {
			sum := sha256.Sum256(req.Body)
			if base64.StdEncoding.EncodeToString(sum[:]) != want {
				return fail(w, http.StatusBadRequest, "BadDigest")
			}
		}
		o := &Object{Bucket: req.Bucket, Key: req.Key, Body: req.Body, Header: req.Header,
			LockMode: hr.Header.Get("X-Amz-Object-Lock-Mode")}
		if u := hr.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"); u != "" {
			t, err := time.Parse(time.RFC3339, u)
			if err != nil {
				return fail(w, http.StatusBadRequest, "InvalidArgument")
			}
			o.RetainUntil = t
		}
		s.store(o)
		w.Header().Set("X-Amz-Version-Id", o.VersionID)
		w.WriteHeader(http.StatusOK)
		return http.StatusOK
	case hr.Method == http.MethodGet || hr.Method == http.MethodHead:
		if latest == nil {
			return fail(w, http.StatusNotFound, "NoSuchKey")
		}
		w.Header().Set("X-Amz-Version-Id", latest.VersionID)
		if latest.LockMode != "" {
			w.Header().Set("X-Amz-Object-Lock-Mode", latest.LockMode)
			w.Header().Set("X-Amz-Object-Lock-Retain-Until-Date", latest.RetainUntil.UTC().Format(time.RFC3339))
		}
		if c := latest.Header.Get("X-Amz-Checksum-Sha256"); c != "" {
			w.Header().Set("X-Amz-Checksum-Sha256", c)
		}
		w.WriteHeader(http.StatusOK)
		if hr.Method == http.MethodGet {
			_, _ = w.Write(latest.Body)
		}
		return http.StatusOK
	case hr.Method == http.MethodDelete:
		if v := hr.URL.Query().Get("versionId"); v != "" {
			for _, o := range versions {
				if o.VersionID == v && o.LockMode == "COMPLIANCE" && o.RetainUntil.After(s.now()) {
					return fail(w, http.StatusForbidden, "AccessDenied")
				}
			}
		}
		s.store(&Object{Bucket: req.Bucket, Key: req.Key, Deleted: true, Header: req.Header})
		w.WriteHeader(http.StatusNoContent)
		return http.StatusNoContent
	default:
		return fail(w, http.StatusNotImplemented, "NotImplemented")
	}
}

type listResult struct {
	XMLName  xml.Name `xml:"ListBucketResult"`
	Name     string   `xml:"Name"`
	Prefix   string   `xml:"Prefix"`
	KeyCount int      `xml:"KeyCount"`
	Contents []struct {
		Key  string `xml:"Key"`
		Size int    `xml:"Size"`
	} `xml:"Contents"`
}

func (s *Server) list(w http.ResponseWriter, bucket, prefix string) int {
	res := listResult{Name: bucket, Prefix: prefix}
	var keys []string
	for id, v := range s.objects {
		b, k, _ := strings.Cut(id, "/")
		if b == bucket && strings.HasPrefix(k, prefix) && !v[len(v)-1].Deleted {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := s.objects[bucket+"/"+k]
		res.Contents = append(res.Contents, struct {
			Key  string `xml:"Key"`
			Size int    `xml:"Size"`
		}{k, len(v[len(v)-1].Body)})
	}
	res.KeyCount = len(res.Contents)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_ = xml.NewEncoder(w).Encode(res)
	return http.StatusOK
}

type versionEntry struct {
	Key          string `xml:"Key"`
	VersionID    string `xml:"VersionId"`
	IsLatest     bool   `xml:"IsLatest"`
	LastModified string `xml:"LastModified"`
	Size         int    `xml:"Size,omitempty"`
	ETag         string `xml:"ETag,omitempty"`
}

type versionsResult struct {
	XMLName       xml.Name       `xml:"ListVersionsResult"`
	Name          string         `xml:"Name"`
	Prefix        string         `xml:"Prefix"`
	IsTruncated   bool           `xml:"IsTruncated"`
	Versions      []versionEntry `xml:"Version"`
	DeleteMarkers []versionEntry `xml:"DeleteMarker"`
}

// listVersions answers ListObjectVersions: every version and delete
// marker under prefix, unpaged.
func (s *Server) listVersions(w http.ResponseWriter, bucket, prefix string) int {
	res := versionsResult{Name: bucket, Prefix: prefix}
	var ids []string
	for id := range s.objects {
		b, k, _ := strings.Cut(id, "/")
		if b == bucket && strings.HasPrefix(k, prefix) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		vs := s.objects[id]
		for i, o := range vs {
			e := versionEntry{Key: o.Key, VersionID: o.VersionID, IsLatest: i == len(vs)-1, LastModified: s.now().UTC().Format(time.RFC3339)}
			if o.Deleted {
				res.DeleteMarkers = append(res.DeleteMarkers, e)
				continue
			}
			sum := md5.Sum(o.Body) //nolint:gosec // protocol ETag
			e.Size, e.ETag = len(o.Body), `"`+fmt.Sprintf("%x", sum)+`"`
			res.Versions = append(res.Versions, e)
		}
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_ = xml.NewEncoder(w).Encode(res)
	return http.StatusOK
}

func fail(w http.ResponseWriter, status int, code string) int {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code></Error>", code)
	return status
}
