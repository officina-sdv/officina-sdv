// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// DecodeConfig refuses unknown fields, duplicate keys and unbounded configuration.
func DecodeConfig(data []byte) (ObserverConfig, error) {
	var cfg ObserverConfig
	if err := validateJSON(data, MaxReceiptBytes); err != nil {
		return cfg, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, errors.New("invalid observer configuration")
	}
	if !cfg.Policy.Enabled || cfg.Policy.Profile != "small" || !cfg.Policy.Conformance || !cfg.Policy.ExistingCluster || len(cfg.Devices) < 3 || len(cfg.Devices) > MaxOSDs {
		return cfg, errors.New("observer requires explicit isolated PoC configuration")
	}
	return cfg, nil
}

// Guard evaluates a fresh API read immediately before a dependent operation.
func Guard(ctx context.Context, api API, cfg ObserverConfig, now func() time.Time) (Decision, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(SampleDeadlineSeconds)*time.Second)
	defer cancel()
	snapshot, err := ReadSnapshot(ctx, api, cfg)
	if err != nil {
		return Decision{}, err
	}
	if ctx.Err() != nil {
		return Decision{}, errors.New("readiness guard deadline exceeded")
	}
	return CheckScalars(snapshot.Policy, snapshot.State, snapshot.Annotations, now())
}

// RunObserver has one cycle at a time; failed observations never refresh success.
// The wait hook is for controlled tests. Production waits fifteen seconds after each cycle.
func RunObserver(ctx context.Context, c Cycle, output io.Writer, wait func(context.Context) error) error {
	if wait == nil {
		wait = func(ctx context.Context) error {
			timer := time.NewTimer(15 * time.Second)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		}
	}
	for ctx.Err() == nil {
		message := "Ceph readiness observation published; original warnings remain visible"
		if err := c.Once(ctx); err != nil {
			message = "Ceph readiness observation unavailable; previous receipt is not renewed"
		}
		if _, err := fmt.Fprintln(output, message); err != nil {
			return err
		}
		if err := wait(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
	return nil
}
