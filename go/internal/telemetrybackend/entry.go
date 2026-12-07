// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package telemetrybackend

import (
    "errors"
    "time"
)

// Entry is a versioned observation. A failed observation is NOT zero usage.
type Entry struct {
 Version int
 Host string
 RunID string
 Sequence uint64
 Stream string
 ObservedAt time.Time
 Data map[string]interface{}
}
func ValidateEntry(e Entry)error {
 if e.Version!=1||e.Host==""||e.RunID==""||
 e.ObservedAt.IsZero()||(e.Stream!="samples"&&e.Stream!="events")||
 len(e.Host)>256||len(e.RunID)>128||e.Data==nil {
  return errors.New("FI telemetry: invalid versioned source identity or observation")
 }
 return nil
}
