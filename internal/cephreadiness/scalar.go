// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const ScalarPrefix = "officina-sdv.github.io/cr-"
const maxScalarInteger = 2147483647

// EncodeScalars emits one closed scalar format. It contains no readiness boolean.
// Signed 32-bit nonnegative integers keep the restricted health VM's decimal
// representation exact; timestamps beyond that envelope are refused.
func EncodeScalars(r Receipt) (map[string]string, error) {
	out := map[string]string{}
	err := scalarWalk(reflect.ValueOf(&r).Elem(), "", func(key string, v reflect.Value) error {
		var value string
		switch v.Kind() {
		case reflect.String:
			value = v.String()
		case reflect.Bool:
			if v.Bool() {
				value = "1"
			} else {
				value = "0"
			}
		default:
			n := v.Int()
			if n < 0 || n > maxScalarInteger {
				return errors.New("scalar integer outside envelope")
			}
			value = strconv.FormatInt(n, 10)
		}
		out[ScalarPrefix+key] = value
		return nil
	}, false, nil)
	if err != nil {
		return nil, err
	}
	if _, err = scalarInventory(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeScalars requires every field and refuses unknown owned keys. Unrelated
// annotations are ignored; a legacy JSON receipt is never a fallback.
func DecodeScalars(a map[string]string) (Receipt, error) {
	var r Receipt
	owned, err := scalarInventory(a)
	if err != nil {
		return r, err
	}
	read := func(key string, v reflect.Value) error {
		value, ok := owned[key]
		if !ok {
			return errors.New("missing scalar field")
		}
		delete(owned, key)
		switch v.Kind() {
		case reflect.String:
			v.SetString(value)
		case reflect.Bool:
			if value != "0" && value != "1" {
				return errors.New("invalid scalar boolean")
			}
			v.SetBool(value == "1")
		default:
			n, err := scalarNumber(value)
			if err != nil {
				return err
			}
			v.SetInt(n)
		}
		return nil
	}
	err = scalarWalk(reflect.ValueOf(&r).Elem(), "", read, true, owned)
	if err != nil {
		return Receipt{}, err
	}
	if len(owned) != 0 {
		return Receipt{}, errors.New("unknown scalar field")
	}
	return r, nil
}

func scalarInventory(a map[string]string) (map[string]string, error) {
	out := map[string]string{}
	bytes := 0
	for key, value := range a {
		if !strings.HasPrefix(key, ScalarPrefix) {
			continue
		}
		bytes += len(key) + len(value)
		if len(out) >= 512 || bytes > MaxReceiptBytes {
			return nil, errors.New("scalar inventory exceeds envelope")
		}
		out[strings.TrimPrefix(key, ScalarPrefix)] = value
	}
	return out, nil
}
func scalarNumber(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != s {
		return 0, errors.New("invalid scalar integer")
	}
	return n, nil
}

// The traversal schema comes exclusively from the fixed Receipt type, not input.
func scalarWalk(v reflect.Value, path string, leaf func(string, reflect.Value) error, decode bool, owned map[string]string) error {
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			key := v.Type().Field(i).Tag.Get("json")
			if path != "" {
				key = path + "-" + key
			}
			if err := scalarWalk(v.Field(i), key, leaf, decode, owned); err != nil {
				return err
			}
		}
	case reflect.Slice:
		limit := MaxEntries
		if path == "facts-osds" {
			limit = MaxOSDs
		}
		n := int64(v.Len())
		if decode {
			raw, ok := owned[path+"-count"]
			if !ok {
				return errors.New("missing scalar count")
			}
			var err error
			n, err = scalarNumber(raw)
			if err != nil {
				return err
			}
			delete(owned, path+"-count")
			if n > int64(limit) {
				return errors.New("scalar count exceeds envelope")
			}
			v.Set(reflect.MakeSlice(v.Type(), int(n), int(n)))
		} else {
			if n > int64(limit) {
				return errors.New("scalar count exceeds envelope")
			}
			if err := leaf(path+"-count", reflect.ValueOf(n)); err != nil {
				return err
			}
		}
		for i := 0; i < int(n); i++ {
			if err := scalarWalk(v.Index(i), path+"-"+strconv.Itoa(i), leaf, decode, owned); err != nil {
				return err
			}
		}
	default:
		return leaf(path, v)
	}
	return nil
}

// CheckScalars applies the same semantic policy after closed scalar decoding.
func CheckScalars(p Policy, st State, a map[string]string, now time.Time) (Decision, error) {
	r, err := DecodeScalars(a)
	if err != nil {
		return Decision{}, err
	}
	data, err := Encode(r)
	if err != nil {
		return Decision{}, err
	}
	return Check(p, st, data, now)
}

// DesiredMetadata binds health evaluation to desired configuration, without
// assuming the numeric OSD identities that the observer resolves independently.
func DesiredMetadata(cfg ObserverConfig) (map[string]string, error) {
	p := cfg.Policy
	p.DesiredDevices = cfg.Devices
	p.ExpectedOSDs = nil
	hash, err := policyHash(p)
	if err != nil {
		return nil, err
	}
	return map[string]string{"officina-sdv.github.io/readiness-policy": hash, "officina-sdv.github.io/readiness-store": p.Store, "officina-sdv.github.io/readiness-osds": strconv.Itoa(len(cfg.Devices))}, nil
}
