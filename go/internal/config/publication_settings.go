// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"time"
)

// These are operational defaults, not immutable spool/record contracts.
// The installer emits the resolved values and runtime reads the approved config.
type PublicationSettings struct {
	StreamingTargetBatchBytes int64
	BatchMaxAge time.Duration
	BaselineCheckpointEvery   time.Duration
	BaselineCheckpointEntries int
	USNPublicationEvery       time.Duration
	USNGroupMaxBytes          int64
}

// Absolute implementation ceiling for in-memory serialized source groups.
// Operators select a smaller limit; raising the ceiling needs code review.
const MaxPublicationGroupDataBytes int64 = 128 << 20

func assignPublicationSetting(p *PublicationSettings, key, raw string) (bool, error) {
	switch key {
	case "spool.streaming_target_batch_bytes", "usn.publication_group_max_bytes":
		n, err := parsePositiveUint64(key, raw)
		if err != nil || n > uint64(1<<63-1) {
			return true, fmt.Errorf("%s must be a positive size within int64", key)
		}
		if key == "spool.streaming_target_batch_bytes" {
			p.StreamingTargetBatchBytes = int64(n)
		} else {
			p.USNGroupMaxBytes = int64(n)
		}
	case "baseline.checkpoint_every", "usn.publication_every", "spool.batch_max_age":
		d, err := parsePositiveDuration(key, raw)
		if err != nil {
			return true, err
		}
		if key == "spool.batch_max_age" {
			p.BatchMaxAge = d
		} else if key == "baseline.checkpoint_every" {
			p.BaselineCheckpointEvery = d
		} else {
			p.USNPublicationEvery = d
		}
	case "baseline.checkpoint_entries":
		n, err := strconv.ParseUint(raw, 10, 31)
		if err != nil || n == 0 {
			return true, errors.New("baseline.checkpoint_entries must be a positive integer")
		}
		p.BaselineCheckpointEntries = int(n)
	default:
		return false, nil
	}
	return true, nil
}

// ResolvePublicationSettings is shared by deployment parsing and the
// installer. Older bounded configs resolve defaults; fresh installs persist
// them explicitly. Nonbounded layouts cannot opt into bounded-only tuning.
func ResolvePublicationSettings(c *Config) error {
	if c == nil {
		return errors.New("FI publication configuration missing")
	}
	p := &c.ProducerResources.Publication
	if !c.BoundedStorage.Configured() {
		if *p != (PublicationSettings{}) || c.ProducerResources.Retirement != (RetirementSettings{}) {
			return errors.New("FI publication tuning requires bounded storage")
		}
		return nil
	}
	if !c.ProducerResources.Configured() || c.Spool.TargetBatchBytes <= 0 || c.Spool.MaxRecordBytes <= 0 {
		return errors.New("FI bounded publication requires explicit producer resources and spool limits")
	}
	if err:=c.ProducerResources.Retirement.Resolve();err!=nil{return err}
	if p.StreamingTargetBatchBytes == 0 {
		p.StreamingTargetBatchBytes = 32 << 20
		if p.StreamingTargetBatchBytes > c.Spool.TargetBatchBytes {
			p.StreamingTargetBatchBytes = c.Spool.TargetBatchBytes
		}
	}
	if p.BatchMaxAge == 0 { p.BatchMaxAge = 5*time.Minute }
	if p.BaselineCheckpointEvery == 0 {
		p.BaselineCheckpointEvery = 30 * time.Second
	}
	if p.BaselineCheckpointEntries == 0 {
		p.BaselineCheckpointEntries = 1024
	}
	if p.USNPublicationEvery == 0 {
		p.USNPublicationEvery = 290 * time.Second
	}
	if p.USNGroupMaxBytes == 0 {
		p.USNGroupMaxBytes = MaxPublicationGroupDataBytes
	}
	if p.StreamingTargetBatchBytes <= 0 || p.StreamingTargetBatchBytes > c.Spool.TargetBatchBytes {
		return errors.New("spool.streaming_target_batch_bytes exceeds configured spool target or is nonpositive")
	}
	if p.BatchMaxAge <= 0 || p.BaselineCheckpointEvery <= 0 || p.BaselineCheckpointEntries <= 0 || p.USNPublicationEvery <= 0 {
		return errors.New("FI publication checkpoint intervals and entry limit must be positive")
	}
	if p.USNGroupMaxBytes < c.Spool.MaxRecordBytes || p.USNGroupMaxBytes > MaxPublicationGroupDataBytes {
		return errors.New("usn.publication_group_max_bytes must admit max_record_bytes and not exceed implementation ceiling")
	}
	return nil
}
