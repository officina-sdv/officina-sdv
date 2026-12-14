// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package rgw

import (
	"context"
	"crypto/md5" //nolint:gosec // S3 requires Content-MD5 on bucket configuration requests
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

type defaultRetention struct {
	Mode string `xml:"Mode"`
	Days int    `xml:"Days"`
}

type lockRule struct {
	DefaultRetention defaultRetention `xml:"DefaultRetention"`
}

type objectLockConfig struct {
	XMLName           xml.Name  `xml:"ObjectLockConfiguration"`
	Xmlns             string    `xml:"xmlns,attr,omitempty"`
	ObjectLockEnabled string    `xml:"ObjectLockEnabled"`
	Rule              *lockRule `xml:"Rule,omitempty"`
}

type versioningConfig struct {
	XMLName xml.Name `xml:"VersioningConfiguration"`
	Xmlns   string   `xml:"xmlns,attr,omitempty"`
	Status  string   `xml:"Status"`
}

const s3Namespace = "http://s3.amazonaws.com/doc/2006-03-01/"

func sub(name string) url.Values { return url.Values{name: {""}} }

// GetBucket implements storage.RGW.
func (c *Client) GetBucket(ctx context.Context, name string) (*storage.Bucket, error) {
	if _, err := c.do(ctx, "HeadBucket "+name, http.MethodHead, "/"+name, nil, nil, nil, "s3"); err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	b := &storage.Bucket{Name: name}
	data, err := c.do(ctx, "GetBucketVersioning "+name, http.MethodGet, "/"+name, sub("versioning"), nil, nil, "s3")
	if err != nil {
		return nil, err
	}
	var v versioningConfig
	if err := xml.Unmarshal(data, &v); err == nil {
		b.Versioning = v.Status == "Enabled"
	}
	data, err = c.do(ctx, "GetObjectLockConfiguration "+name, http.MethodGet, "/"+name, sub("object-lock"), nil, nil, "s3")
	switch {
	case isNotFound(err):
		return b, nil
	case err != nil:
		return nil, err
	}
	var ol objectLockConfig
	if err := xml.Unmarshal(data, &ol); err != nil {
		return nil, fmt.Errorf("rgw GetObjectLockConfiguration %s: %w", name, err)
	}
	b.ObjectLock = ol.ObjectLockEnabled == "Enabled"
	if ol.Rule != nil {
		b.DefaultRetention = &storage.Retention{Mode: ol.Rule.DefaultRetention.Mode, Days: ol.Rule.DefaultRetention.Days}
	}
	return b, nil
}

func xmlBody(v any) ([]byte, http.Header, error) {
	body, err := xml.Marshal(v)
	if err != nil {
		return nil, nil, err
	}
	sum := md5.Sum(body) //nolint:gosec // integrity header required by S3, not a security control
	h := http.Header{}
	h.Set("Content-Type", "application/xml")
	h.Set("Content-MD5", base64.StdEncoding.EncodeToString(sum[:]))
	return body, h, nil
}

// CreateBucket implements storage.RGW: the bucket, with object lock enabled
// at creation when asked, then versioning and the default retention.
func (c *Client) CreateBucket(ctx context.Context, b storage.Bucket) error {
	h := http.Header{}
	if b.ObjectLock {
		h.Set("X-Amz-Bucket-Object-Lock-Enabled", "true")
	}
	if _, err := c.do(ctx, "CreateBucket "+b.Name, http.MethodPut, "/"+b.Name, nil, h, nil, "s3"); err != nil {
		return err
	}
	if b.Versioning {
		body, vh, err := xmlBody(versioningConfig{Xmlns: s3Namespace, Status: "Enabled"})
		if err != nil {
			return err
		}
		if _, err := c.do(ctx, "PutBucketVersioning "+b.Name, http.MethodPut, "/"+b.Name, sub("versioning"), vh, body, "s3"); err != nil {
			return err
		}
	}
	if b.ObjectLock && b.DefaultRetention != nil {
		cfg := objectLockConfig{Xmlns: s3Namespace, ObjectLockEnabled: "Enabled",
			Rule: &lockRule{DefaultRetention: defaultRetention{Mode: b.DefaultRetention.Mode, Days: b.DefaultRetention.Days}}}
		body, lh, err := xmlBody(cfg)
		if err != nil {
			return err
		}
		if _, err := c.do(ctx, "PutObjectLockConfiguration "+b.Name, http.MethodPut, "/"+b.Name, sub("object-lock"), lh, body, "s3"); err != nil {
			return err
		}
	}
	return nil
}
