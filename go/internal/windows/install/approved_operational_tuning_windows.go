// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
	"errors"
	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"time"
)

// ApprovedOperationalTuning carries only existing operator-controlled
// values through the sealed fresh-install plan. It does not carry source
// identity, trust, privileges, ACLs, paths, or lifecycle authorization.
// A zero value is the existing installer defaults for manual proposals.
// All fields are values, so plan copies and JSON approval digests bind them.
type ApprovedOperationalTuning struct {
	CollectionEvery        time.Duration
	SupportingRefreshEvery time.Duration
	USNEvery               time.Duration
	WindowsSecurityEvery   time.Duration
	ReceiverTimeout        time.Duration
	Sender                 config.SenderSettings
	Spool                  config.SpoolSettings
}

func approvedOperationalTuning(c config.Config) ApprovedOperationalTuning {
	if !c.BoundedStorage.Configured() {
		return ApprovedOperationalTuning{}
	}
	return ApprovedOperationalTuning{
		CollectionEvery:        c.Collector.CollectionEvery,
		SupportingRefreshEvery: c.Collector.SupportingRefreshEvery,
		USNEvery:               c.Collector.USNEvery,
		WindowsSecurityEvery:   c.Collector.WindowsSecurityEvery,
		ReceiverTimeout:        c.Receiver.Timeout,
		Sender:                 c.Sender,
		Spool:                  c.Spool,
	}
}

// Preserve the exact operator values, not a second independent parser.
// The normal render/parse/compare gate remains authoritative for every
// configured limit. Do not apply overrides to the legacy layout.
func applyApprovedOperationalTuning(c *config.Config, t ApprovedOperationalTuning) error {
	if c == nil {
		return errors.New("FI approved operational configuration missing")
	}
	if t == (ApprovedOperationalTuning{}) {
		return nil
	}
	if !c.BoundedStorage.Configured() {
		return errors.New("FI approved operational tuning requires bounded storage")
	}
	if t.CollectionEvery <= 0 || t.SupportingRefreshEvery <= 0 || t.USNEvery <= 0 || t.WindowsSecurityEvery <= 0 || t.ReceiverTimeout <= 0 ||
		t.Sender.GenerationInterval <= 0 || t.Sender.GenerationMaxEncodedBytes == 0 || t.Sender.GenerationTransferTimeout <= 0 || t.Sender.PollInterval <= 0 || t.Sender.RetryBackoff <= 0 || t.Sender.RecoveryTimeout <= 0 ||
		t.Spool.MaxBatchRecords <= 0 || t.Spool.MaxRecordBytes <= 0 || t.Spool.TargetBatchBytes <= 0 {
		return errors.New("FI approved operational tuning is incomplete or nonpositive")
	}
	c.Collector.CollectionEvery = t.CollectionEvery
	c.Collector.SupportingRefreshEvery = t.SupportingRefreshEvery
	c.Collector.USNEvery = t.USNEvery
	c.Collector.WindowsSecurityEvery = t.WindowsSecurityEvery
	c.Receiver.Timeout = t.ReceiverTimeout
	c.Sender = t.Sender
	c.Spool = t.Spool
	return nil
}
