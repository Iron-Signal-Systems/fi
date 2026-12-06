// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// This handoff-local state is not shared across workers or transactions.
// The existing projector produces the exact same SQL values in either mode.
type serverBaselineObservationCopyKey struct{}

const (
	serverBaselineCopyMaxRows = 8192
	serverBaselineCopyMaxBytes = 32 << 20
)

var serverBaselineCopyColumns = []string{
	"source_record_id", "run_id", "source_volume_scope_id", "root_path",
	"ntfs_volume_id", "ntfs_object_id", "observed_at", "observation_status",
	"ntfs_evidence", "content_hash_evidence",
}

type serverBaselineObservationCopyState struct {
	rows [][]any
	bytes int
	copied, calls int64
	wall time.Duration
}

func (s *serverBaselineObservationCopyState) add(ctx context.Context, tx pgx.Tx, row []any, size int) error {
	if s == nil || ctx == nil || tx == nil || len(row) != len(serverBaselineCopyColumns) || size <= 0 {
		return errors.New("FI server baseline COPY: invalid projection")
	}
	id, ok := row[0].(int64)
	if !ok || id <= 0 {
		return errors.New("FI server baseline COPY: missing exact source parent")
	}
	if len(s.rows) > 0 && (len(s.rows) >= serverBaselineCopyMaxRows || size > serverBaselineCopyMaxBytes-s.bytes) {
		if err := s.flush(ctx, tx); err != nil { return err }
	}
	s.rows = append(s.rows, row)
	s.bytes += size
	// A single large already-validated observation is isolated immediately.
	if len(s.rows) >= serverBaselineCopyMaxRows || s.bytes >= serverBaselineCopyMaxBytes {
		return s.flush(ctx, tx)
	}
	return nil
}

func (s *serverBaselineObservationCopyState) flush(ctx context.Context, tx pgx.Tx) error {
	if s == nil || ctx == nil || tx == nil {
		return errors.New("FI server baseline COPY: invalid transaction")
	}
	if len(s.rows) == 0 { return nil }
	want := int64(len(s.rows))
	start := time.Now()
	n, err := tx.CopyFrom(ctx, pgx.Identifier{"fi", "server_baseline_observation"},
		serverBaselineCopyColumns, pgx.CopyFromRows(s.rows))
	s.wall += time.Since(start)
	if err != nil { return fmt.Errorf("FI server baseline observation COPY: %w", err) }
	if n != want { return fmt.Errorf("FI server baseline observation COPY short write: %d of %d", n, want) }
	s.copied += n
	s.calls++
	clear(s.rows)
	s.rows = s.rows[:0]
	s.bytes = 0
	return nil
}
