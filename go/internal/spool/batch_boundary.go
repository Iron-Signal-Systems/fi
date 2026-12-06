// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package spool

import "time"

// BatchBoundary describes an encoded transport batch, not a source
// checkpoint or native API read. A record larger than the target may
// stand alone if the independent maximum record size admits it.
type BatchBoundary struct {
	MaxRecords int
	TargetBytes int64
	MaxAge time.Duration
}

type BatchClosure string

const (
	BatchRemainOpen BatchClosure = ""
	BatchRecordLimit BatchClosure = "record_limit"
	BatchByteLimit BatchClosure = "byte_limit"
	BatchAgeLimit BatchClosure = "age_limit"
)

// BeforeAppend prevents splitting an encoded record across batches.
func (b BatchBoundary) BeforeAppend(count int, bytes, nextBytes int64) BatchClosure {
	if count <= 0 { return BatchRemainOpen }
	if count >= b.MaxRecords { return BatchRecordLimit }
	if nextBytes > b.TargetBytes || bytes > b.TargetBytes-nextBytes { return BatchByteLimit }
	return BatchRemainOpen
}

// AfterAppend reports the first satisfied publication limit. Age is
// evaluated from a monotonic clock by the live owner; deterministic
// replay deliberately leaves MaxAge zero.
func (b BatchBoundary) AfterAppend(count int, bytes int64, age time.Duration) BatchClosure {
	if count <= 0 { return BatchRemainOpen }
	if count >= b.MaxRecords { return BatchRecordLimit }
	if bytes >= b.TargetBytes { return BatchByteLimit }
	if b.MaxAge > 0 && age >= b.MaxAge { return BatchAgeLimit }
	return BatchRemainOpen
}
