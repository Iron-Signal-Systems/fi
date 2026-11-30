// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package resourcejournal

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
)

const (
	timestampLayout = "2006-01-02T15:04:05.000000000Z"
	sampleInterval  = 5 * time.Second
)

type RecordKind string

const (
	// ExecutableStart records one fi-collector.exe process launch. It is intentionally
	// stored in the same resource journal so later analysis can identify the
	// exact executable that was started even when the selected CLI command does
	// not itself create a bounded resource-tracked operation.
	ExecutableStart RecordKind = "ExecutableStart"

	ResourceSample  RecordKind = "ResourceSample"
	ResourceSummary RecordKind = "ResourceSummary"
)

// Record is one immutable FI runtime/resource observation.
//
// ExecutableStart records the executable path and SHA-256 at process startup.
// ResourceSample and ResourceSummary additionally correlate process resource
// usage to one bounded FI operation by OperationID.
//
// ExecutablePath and ExecutableSHA256 identify the exact fi-collector.exe file associated
// with the process producing this record. They are source identity facts, not an
// independent attestation that the executable is trusted.
type Record struct {
	RecordKind       RecordKind `json:"record_kind"`
	ScopeID          string     `json:"scope_id"`
	ObservedAt       string     `json:"observed_at"`
	ExecutablePath   string     `json:"executable_path"`
	ExecutableSHA256 string     `json:"executable_sha256"`

	OperationID   string                `json:"operation_id,omitempty"`
	OperationKind records.OperationKind `json:"operation_kind,omitempty"`

	Elapsed100Nanoseconds      string `json:"elapsed_100ns,omitempty"`
	CPU100Nanoseconds          string `json:"cpu_100ns,omitempty"`
	WorkingSetBytes            string `json:"working_set_bytes,omitempty"`
	PrivateBytes               string `json:"private_bytes,omitempty"`
	PeakWorkingSetBytes        string `json:"peak_working_set_bytes,omitempty"`
	PeakPrivateBytes           string `json:"peak_private_bytes,omitempty"`
	ReadOperations             string `json:"read_operations,omitempty"`
	ReadBytes                  string `json:"read_bytes,omitempty"`
	WriteOperations            string `json:"write_operations,omitempty"`
	WriteBytes                 string `json:"write_bytes,omitempty"`
	OtherOperations            string `json:"other_operations,omitempty"`
	OtherBytes                 string `json:"other_bytes,omitempty"`
	SampleIntervalMilliseconds string `json:"sample_interval_ms,omitempty"`
}

// Tracker samples FI process resource usage for one bounded operation. It keeps
// the periodic sampling loop in memory and writes compact immutable observations
// to the separate resource journal.
type Tracker struct {
	path        string
	operationID string
	scopeID     string
	kind        records.OperationKind
	executable  runtimeidentity.Executable
	startedAt   time.Time
	start       process.Snapshot
	peakWorking uint64
	peakPrivate uint64
	stop        chan struct{}
	done        chan struct{}
	stopOnce    sync.Once
	mu          sync.Mutex
	sampleErr   error
}

func DefaultPath(scopeID string) (string, error) {
	if !safeScopeID(scopeID) {
		return "", fmt.Errorf("invalid scope id for resource journal filename")
	}
	// FI v1 must not create a second, unprotected FI/state outside the
	// installed native custody root. The runtime owner already resolves
	// the sealed storage.state_dir and rejects conflicting overrides.
	ownerPath, err := runtimeowner.DefaultPath()
	if err != nil {
		return "", fmt.Errorf("resolve installed FI native custody journal root: %w", err)
	}
	return filepath.Join(filepath.Dir(ownerPath), scopeID+"-resources.jsonl"), nil
}

// AppendExecutableStart appends one process-start identity record to the resource
// journal. It is used once by fi-collector.exe at process startup, before command dispatch.
func AppendExecutableStart(path string, scopeID string) error {
	if !safeScopeID(scopeID) {
		return fmt.Errorf("invalid scope id for resource journal filename")
	}

	executable, err := runtimeidentity.CurrentExecutable()
	if err != nil {
		return err
	}

	record := Record{
		RecordKind:       ExecutableStart,
		ScopeID:          scopeID,
		ObservedAt:       time.Now().UTC().Format(timestampLayout),
		ExecutablePath:   executable.Path,
		ExecutableSHA256: executable.SHA256,
	}
	return appendRecord(path, record)
}

// Start begins resource tracking for one operation. It immediately records one
// ResourceSample, then records another sample every five seconds until Finish.
func Start(
	path string,
	operationID string,
	scopeID string,
	kind records.OperationKind,
) (*Tracker, error) {
	if err := validateOperationIdentity(operationID, scopeID, kind); err != nil {
		return nil, err
	}

	executable, err := runtimeidentity.CurrentExecutable()
	if err != nil {
		return nil, err
	}

	snapshot, err := process.Current()
	if err != nil {
		return nil, err
	}

	tracker := &Tracker{
		path:        path,
		operationID: operationID,
		scopeID:     scopeID,
		kind:        kind,
		executable:  executable,
		startedAt:   time.Now().UTC(),
		start:       snapshot,
		peakWorking: snapshot.WorkingSetBytes,
		peakPrivate: snapshot.PrivateBytes,
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
	}

	if err := tracker.appendSnapshot(ResourceSample, snapshot, tracker.startedAt); err != nil {
		return nil, err
	}

	go tracker.sampleLoop()
	return tracker, nil
}

// Finish stops periodic sampling, captures a final process snapshot, and writes
// one ResourceSummary for the operation.
func (tracker *Tracker) Finish() error {
	tracker.stopOnce.Do(func() {
		close(tracker.stop)
	})
	<-tracker.done

	finalSnapshot, finalErr := process.Current()
	if finalErr == nil {
		finalErr = tracker.appendSnapshot(ResourceSummary, finalSnapshot, time.Now().UTC())
	}

	tracker.mu.Lock()
	sampleErr := tracker.sampleErr
	tracker.mu.Unlock()

	return errors.Join(sampleErr, finalErr)
}

func (tracker *Tracker) sampleLoop() {
	defer close(tracker.done)

	ticker := time.NewTicker(sampleInterval)
	defer ticker.Stop()

	for {
		select {
		case observedAt := <-ticker.C:
			snapshot, err := process.Current()
			if err == nil {
				err = tracker.appendSnapshot(ResourceSample, snapshot, observedAt.UTC())
			}
			if err != nil {
				tracker.mu.Lock()
				if tracker.sampleErr == nil {
					tracker.sampleErr = err
				}
				tracker.mu.Unlock()
				return
			}

		case <-tracker.stop:
			return
		}
	}
}

func (tracker *Tracker) appendSnapshot(
	kind RecordKind,
	snapshot process.Snapshot,
	observedAt time.Time,
) error {
	tracker.mu.Lock()
	if snapshot.WorkingSetBytes > tracker.peakWorking {
		tracker.peakWorking = snapshot.WorkingSetBytes
	}
	if snapshot.PrivateBytes > tracker.peakPrivate {
		tracker.peakPrivate = snapshot.PrivateBytes
	}
	peakWorking := tracker.peakWorking
	peakPrivate := tracker.peakPrivate
	tracker.mu.Unlock()

	record := Record{
		RecordKind:                 kind,
		OperationID:                tracker.operationID,
		ScopeID:                    tracker.scopeID,
		OperationKind:              tracker.kind,
		ObservedAt:                 observedAt.Format(timestampLayout),
		ExecutablePath:             tracker.executable.Path,
		ExecutableSHA256:           tracker.executable.SHA256,
		Elapsed100Nanoseconds:      uintString(duration100Nanoseconds(observedAt.Sub(tracker.startedAt))),
		CPU100Nanoseconds:          uintString(delta(snapshot.CPU100Nanoseconds, tracker.start.CPU100Nanoseconds)),
		WorkingSetBytes:            uintString(snapshot.WorkingSetBytes),
		PrivateBytes:               uintString(snapshot.PrivateBytes),
		PeakWorkingSetBytes:        uintString(peakWorking),
		PeakPrivateBytes:           uintString(peakPrivate),
		ReadOperations:             uintString(delta(snapshot.ReadOperationCount, tracker.start.ReadOperationCount)),
		ReadBytes:                  uintString(delta(snapshot.ReadTransferBytes, tracker.start.ReadTransferBytes)),
		WriteOperations:            uintString(delta(snapshot.WriteOperationCount, tracker.start.WriteOperationCount)),
		WriteBytes:                 uintString(delta(snapshot.WriteTransferBytes, tracker.start.WriteTransferBytes)),
		OtherOperations:            uintString(delta(snapshot.OtherOperationCount, tracker.start.OtherOperationCount)),
		OtherBytes:                 uintString(delta(snapshot.OtherTransferBytes, tracker.start.OtherTransferBytes)),
		SampleIntervalMilliseconds: uintString(uint64(sampleInterval / time.Millisecond)),
	}
	return appendRecord(tracker.path, record)
}

func appendRecord(path string, record Record) error {
	if err := validateRecord(record); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(file)
	if err := encoder.Encode(record); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// ReadAll reads and validates one resource journal. It is intended for tests and
// diagnostics; PostgreSQL will own long-term resource history after transport.
//
// Legacy ResourceSample/ResourceSummary records written before executable
// fingerprinting was introduced are still accepted when both executable fields
// are absent. ExecutableStart records and all newly written resource records
// require both executable fields.
func ReadAll(path string) ([]Record, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	result := make([]Record, 0)
	scanner := bufio.NewScanner(file)
	buffer := make([]byte, 64*1024)
	scanner.Buffer(buffer, 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		var record Record
		if err := json.Unmarshal(line, &record); err != nil {
			return nil, err
		}
		if err := validateRecord(record); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func validateRecord(record Record) error {
	switch record.RecordKind {
	case ExecutableStart:
		if record.ScopeID == "" {
			return errors.New("Required: scope_id")
		}
		if _, err := time.Parse(timestampLayout, record.ObservedAt); err != nil {
			return errors.New("InvalidTimestamp: observed_at")
		}
		return validateExecutableIdentity(record, false)

	case ResourceSample, ResourceSummary:
		if err := validateOperationIdentity(record.OperationID, record.ScopeID, record.OperationKind); err != nil {
			return err
		}
		if _, err := time.Parse(timestampLayout, record.ObservedAt); err != nil {
			return errors.New("InvalidTimestamp: observed_at")
		}
		if err := validateExecutableIdentity(record, true); err != nil {
			return err
		}

		for name, value := range map[string]string{
			"elapsed_100ns":          record.Elapsed100Nanoseconds,
			"cpu_100ns":              record.CPU100Nanoseconds,
			"working_set_bytes":      record.WorkingSetBytes,
			"private_bytes":          record.PrivateBytes,
			"peak_working_set_bytes": record.PeakWorkingSetBytes,
			"peak_private_bytes":     record.PeakPrivateBytes,
			"read_operations":        record.ReadOperations,
			"read_bytes":             record.ReadBytes,
			"write_operations":       record.WriteOperations,
			"write_bytes":            record.WriteBytes,
			"other_operations":       record.OtherOperations,
			"other_bytes":            record.OtherBytes,
			"sample_interval_ms":     record.SampleIntervalMilliseconds,
		} {
			if value == "" {
				return fmt.Errorf("Required: %s", name)
			}
			if _, err := strconv.ParseUint(value, 10, 64); err != nil {
				return fmt.Errorf("InvalidUnsignedInteger: %s", name)
			}
		}
		return nil

	default:
		return errors.New("UnsupportedValue: record_kind")
	}
}

// validateExecutableIdentity accepts both fields missing only for legacy
// ResourceSample/ResourceSummary records. ExecutableStart never permits that.
func validateExecutableIdentity(record Record, allowLegacyMissing bool) error {
	switch {
	case record.ExecutablePath == "" && record.ExecutableSHA256 == "" && allowLegacyMissing:
		return nil
	case record.ExecutablePath == "":
		return errors.New("Required: executable_path")
	case record.ExecutableSHA256 == "":
		return errors.New("Required: executable_sha256")
	}

	decoded, err := hex.DecodeString(record.ExecutableSHA256)
	if err != nil || len(decoded) != 32 {
		return errors.New("InvalidSHA256: executable_sha256")
	}
	if strings.ToLower(record.ExecutableSHA256) != record.ExecutableSHA256 {
		return errors.New("NonCanonicalSHA256: executable_sha256")
	}
	return nil
}

func validateOperationIdentity(
	operationID string,
	scopeID string,
	kind records.OperationKind,
) error {
	const probeTime = "2026-01-01T00:00:00.000000000Z"
	probe := records.OperationRecord{
		OperationID: operationID,
		ScopeID:     scopeID,
		Kind:        kind,
		StartedAt:   probeTime,
		FinishedAt:  probeTime,
		Outcome:     records.OperationComplete,
	}
	return records.ValidateOperationRecord(probe)
}

func delta(current uint64, start uint64) uint64 {
	if current < start {
		return 0
	}
	return current - start
}

func duration100Nanoseconds(value time.Duration) uint64 {
	if value <= 0 {
		return 0
	}
	return uint64(value / (100 * time.Nanosecond))
}

func uintString(value uint64) string {
	return strconv.FormatUint(value, 10)
}

func safeScopeID(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return !strings.HasPrefix(value, ".")
}
