// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
	"context"
	"encoding/json"
	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
	"time"
)

type usnReservedRecords struct {
	records  []spool.ReplayRecord
	bytes    int64
	maxBytes int64
}

// Preparation owns memory only; no durable object exists to abandon.
func (r *usnReservedRecords) Abandon() error { return nil }
func (r *usnReservedRecords) Append(kind, scope string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if r.maxBytes <= 0 || int64(len(raw)) > r.maxBytes-r.bytes {
		return spool.ErrReservedGroupTooLarge
	}
	r.bytes += int64(len(raw))
	r.records = append(r.records, spool.ReplayRecord{Kind: kind, ScopeID: scope, Payload: raw})
	return nil
}

type usnPublicationSettingsKey struct{}

func usnPublicationSettings(ctx context.Context, bounded bool) (time.Duration, int64, error) {
	if !bounded {
		return spool.IndependentPublicationInterval, spool.MaxReservedGroupDataBytes, nil
	}
	p, ok := ctx.Value(usnPublicationSettingsKey{}).(config.PublicationSettings)
	if !ok || p.USNPublicationEvery <= 0 || p.USNGroupMaxBytes <= 0 || p.USNGroupMaxBytes > spool.MaxReservedGroupDataBytes {
		return 0, 0, spool.ErrBatchCapacityAuthority
	}
	return p.USNPublicationEvery, p.USNGroupMaxBytes, nil
}
