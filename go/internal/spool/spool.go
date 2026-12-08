// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package spool

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	RecordVersion           = "fi-spool-record/0.1"
	ManifestVersion         = "fi-batch-manifest/0.1"
	DefaultBatchSize        = 262144
	// Independent producer release policy; size and safety boundaries may close earlier.
	IndependentBatchRecords = 250000
	IndependentPublicationInterval = 4*time.Minute + 50*time.Second
	DefaultTargetBatchBytes = 128 * 1024 * 1024
	DefaultMaxBatchBytes    = 64 * 1024 * 1024
	// Bound per-writer memory while coalescing small record writes.
	spoolWriteBufferBytes = 256 * 1024
)

var (
	ErrWriterClosed       = errors.New("FI spool writer is closed")
	ErrBatchHashMismatch  = errors.New("FI batch SHA-256 mismatch")
	ErrBatchCountMismatch = errors.New("FI batch record count mismatch")
	ErrBatchSizeMismatch  = errors.New("FI batch byte count mismatch")
	ErrRecordTooLarge     = errors.New("FI spool record exceeds maximum batch bytes")
)

var (
	policyMu         sync.RWMutex
	configuredPolicy Policy
	policyConfigured bool
    accountedLanes map[string]*AccountedLane // immutable after bounded startup
)

type Policy struct {
	Directory        string
	ReleaseDirectory string // Optional independent producer checkpoint handoff.
	MaxBatchRecords  int
	MaxRecordBytes   int64
	TargetBatchBytes int64
}

func validatePolicy(value Policy) error {
	if value.Directory == "" {
		return errors.New("FI spool policy directory is required")
	}
	if value.ReleaseDirectory!="" {
        if !filepath.IsAbs(value.Directory)||!filepath.IsAbs(value.ReleaseDirectory)||
            !strings.EqualFold(filepath.Clean(value.ReleaseDirectory),filepath.Join(filepath.Dir(filepath.Clean(value.Directory)),"release")){
            return errors.New("FI release directory must be the exact producer-local spool sibling")
        }
        if err:=verifyReleaseDirectory(value.ReleaseDirectory);err!=nil{return err}
    }
	if value.MaxBatchRecords <= 0 {
		return errors.New("FI spool policy max batch records must be greater than zero")
	}
	if value.MaxRecordBytes <= 0 {
		return errors.New("FI spool policy max record bytes must be greater than zero")
	}
	if value.TargetBatchBytes <= 0 {
		return errors.New("FI spool policy target batch bytes must be greater than zero")
	}

    return nil
}

func ConfigurePolicy(value Policy)error{
    if err:=validatePolicy(value);err!=nil{return err}
	policyMu.Lock()
	defer policyMu.Unlock()

	if len(accountedLanes)!=0{return errors.New("FI bounded spool lanes already configured")}
	if policyConfigured {
		if configuredPolicy != value {
			return errors.New("FI spool policy is already configured with different startup values")
		}
		return nil
	}

	configuredPolicy = value
	policyConfigured = true
	return nil
}

func currentPolicy() (Policy, bool) {
	policyMu.RLock()
	defer policyMu.RUnlock()
	return configuredPolicy, policyConfigured
}

type CollectorIdentity struct {
	ExecutablePath   string `json:"executable_path"`
	ExecutableSHA256 string `json:"executable_sha256"`
}

type Record struct {
	Version    string          `json:"version"`
	RecordKind string          `json:"record_kind"`
	ScopeID    string          `json:"scope_id"`
	WrittenAt  string          `json:"written_at"`
	Payload    json.RawMessage `json:"payload"`
}

type Manifest struct {
	Version         string            `json:"version"`
	BatchID         string            `json:"batch_id"`
	TargetBatchSize int               `json:"target_batch_size"`
	RecordCount     int               `json:"record_count"`
	DataBytes       int64             `json:"data_bytes"`
	DataSHA256      string            `json:"data_sha256"`
	DataFile        string            `json:"data_file"`
	Collector       CollectorIdentity `json:"collector"`
	CreatedAt       string            `json:"created_at"`
	CompletedAt     string            `json:"completed_at"`
}

type FinalizedBatch struct {
	DataPath     string   `json:"data_path"`
	ManifestPath string   `json:"manifest_path"`
	Manifest     Manifest `json:"manifest"`
	// ManifestSHA256 binds the independently verified work pair to the exact
	// manifest bytes published while the rollover boundary is held.
	ManifestSHA256 string `json:"-"`
}

type Verification struct {
	Verified bool     `json:"verified"`
	DataPath string   `json:"data_path"`
	Manifest Manifest `json:"manifest"`
}

type Writer struct {
	dir              string
	workDir          string
	batchSize        int
	targetBatchBytes int64
	maxBatchBytes    int64
	collector        CollectorIdentity
	file             *os.File
	buffer           *bufio.Writer
	openPath         string
	batchID          string
	createdAt        string
	count            int
	dataBytes        int64
	dataHasher       hash.Hash
	pending          *preparedBatch
	closed           bool
	finalized        []FinalizedBatch
	capacity *BatchCapacityAuthority
    independent bool
	allocation *batchAllocation
	capacityFailed bool
 route *batchDestinationRoute
}

func DefaultDir() (string, error) {
    if accountedLaneMode(){return "",errors.New("FI bounded spool requires explicit source-volume routing")}
	if value, ok := currentPolicy(); ok {
		return value.Directory, nil
	}
	if value := os.Getenv("FI_SPOOL_DIR"); value != "" {
		return value, nil
	}
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return "", errors.New("ProgramData is not set")
	}
	return filepath.Join(programData, "FI", "spool"), nil
}

func NewWriter(dir string, batchSize int, collector CollectorIdentity) (*Writer, error) {
    if lane,active:=configuredAccountedLane(dir);active{
        if lane==nil{return nil,ErrBatchCapacityAuthority}
        return lane.NewWriter(collector)
    }
    p,configured:=currentPolicy()
    return newWriter(dir,batchSize,collector,p,configured,currentBatchCapacity(),false)
}

func newWriter(dir string,batchSize int,collector CollectorIdentity,value Policy,configured bool,capacity *BatchCapacityAuthority,existingOnly bool)(*Writer,error){
	if dir == "" {
		return nil, errors.New("spool directory is required")
	}
	if batchSize <= 0 {
		return nil, errors.New("batch size must be greater than zero")
	}
	if collector.ExecutablePath == "" || !validSHA256(collector.ExecutableSHA256) {
		return nil, errors.New("collector executable identity is invalid")
	}

	targetBatchBytes := int64(DefaultTargetBatchBytes)
	maxRecordBytes := int64(DefaultMaxBatchBytes)
	if configured {
		batchSize = value.MaxBatchRecords
		targetBatchBytes = value.TargetBatchBytes
		maxRecordBytes = value.MaxRecordBytes
		if dir != value.Directory {
			return nil, fmt.Errorf(
				"FI spool writer directory %q does not match configured directory %q",
				dir,
				value.Directory,
			)
		}
	}

	if existingOnly {
        if err:=verifyReleaseDirectory(dir);err!=nil{return nil,err}
    }else if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	publicationDir, err :=
		resolveDirectoryPath(
			filepath.Clean(dir),
		)
	if err != nil {
		return nil, fmt.Errorf(
			"resolve FI spool publication directory: %w",
			err,
		)
	}

	workDir, err :=
		CollectorWorkDir(
			dir,
		)
	if err != nil {
		return nil, err
	}

	if existingOnly {
        if err:=verifyReleaseDirectory(workDir);err!=nil{return nil,err}
    }else if err := os.MkdirAll(workDir, 0o700); err != nil {
		return nil, fmt.Errorf(
			"create FI collector work directory: %w",
			err,
		)
	}

	workInfo, err :=
		os.Lstat(workDir)
	if err != nil {
		return nil, fmt.Errorf(
			"inspect FI collector work directory: %w",
			err,
		)
	}
	if workInfo.Mode()&os.ModeSymlink != 0 ||
		!workInfo.IsDir() {
		return nil, errors.New(
			"FI collector work path must name a real directory",
		)
	}

	return &Writer{
		dir:              publicationDir,
		workDir:          workDir,
		batchSize:        batchSize,
		targetBatchBytes: targetBatchBytes,
		maxBatchBytes:    maxRecordBytes,
		collector:        collector,
		finalized:        []FinalizedBatch{},
		capacity: capacity,
        independent:configured&&value.ReleaseDirectory!="",
	}, nil
}

func (w *Writer) Append(recordKind, scopeID string, payload any) error {
	if w == nil || w.closed {
		return ErrWriterClosed
	}
	if w.capacityFailed{return ErrBatchCapacityAuthority}
	if w.pending != nil {
		return ErrWriterPendingFinalization
	}
	encoded,err:=encodeSpoolRecord(recordKind,scopeID,payload,w.maxBatchBytes)
	if err!=nil{return err}
	return w.appendStreamingEncoded(encoded)
}

func(w *Writer) appendStreamingEncoded(encoded []byte)error{
	encodedBytes:=int64(len(encoded))

	if w.file == nil {
		if err := w.openBatchForRecord(encodedBytes); err != nil {
			return err
		}
	}

	boundary := BatchBoundary{MaxRecords: w.batchSize, TargetBytes: w.targetBatchBytes}
	if boundary.BeforeAppend(w.count, w.dataBytes, encodedBytes) != BatchRemainOpen {
		if err := w.finalizeCurrent(); err != nil {
			return err
		}
		if err := w.openBatchForRecord(encodedBytes); err != nil {
			return err
		}
	}

	if err:=w.appendEncoded(encoded);err!=nil{return err}

	if boundary.AfterAppend(w.count, w.dataBytes, 0) != BatchRemainOpen {
		return w.finalizeCurrent()
	}

	return nil
}

// encodeSpoolRecord is shared by ordinary streaming and whole-source-task
// preparation. The exact encoded bytes are retained until admission.
func encodeSpoolRecord(recordKind,scopeID string,payload any,maxRecordBytes int64)([]byte,error){
	if recordKind == "" || scopeID == "" {
		return nil,errors.New("record kind and scope ID are required")
	}

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil,err
	}
	record := Record{
		Version:    RecordVersion,
		RecordKind: recordKind,
		ScopeID:    scopeID,
		WrittenAt:  canonicalNow(),
		Payload:    rawPayload,
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return nil,err
	}
	encoded = append(encoded, '\n')

	encodedBytes := int64(len(encoded))
	if encodedBytes > maxRecordBytes {
		return nil,fmt.Errorf(
			"%w: record bytes %d exceed limit %d",
			ErrRecordTooLarge,
			encodedBytes,
			maxRecordBytes,
		)
	}

	return encoded,nil
}

func (w *Writer) appendEncoded(encoded []byte)error{
	encodedBytes:=int64(len(encoded))
	if w.buffer == nil { return errors.New("FI spool write buffer unavailable") }
	written, err := w.buffer.Write(encoded)
	if err != nil {
		return err
	}
	if written != len(encoded) {
		return io.ErrShortWrite
	}
	if _, err := w.dataHasher.Write(encoded); err != nil {
		return err
	}

	w.dataBytes += encodedBytes
	w.count++

	return nil
}

// Flush creates a durable, verified-ready publication boundary without
// closing the writer, used for bounded root-evaluation progress checkpoints.
func (w *Writer) Flush() error {
 if w==nil||w.closed{return ErrWriterClosed}
 return w.finalizeCurrent()
}

func (w *Writer) Close() error {
	if w == nil || w.closed {
		return nil
	}
	if err := w.finalizeCurrent(); err != nil {
		return err
	}
	w.closed = true
	return nil
}

// Abandon ends a failed or interrupted writer WITHOUT publishing its open
// partial batch. The .open work object is deliberately retained for the
// normal interrupted-artifact recovery/quarantine path. Close MUST NOT be
// used for abort: Close would finalize and publish partial source evidence.
func (w *Writer) Abandon() error {
    if w == nil || w.closed {
        return nil
    }
    w.closed=true
    if w.file==nil{
        return w.settleBatchAllocation()
    }
    file:=w.file
    w.file=nil
    // Preserve accepted open-work bytes for quarantine; never publish them.
    var flushErr error
    if w.buffer!=nil{flushErr=w.buffer.Flush();w.buffer=nil}
    closeErr:=file.Close()
    return errors.Join(flushErr,closeErr,w.settleBatchAllocation())
}

// ForgetFinalizedBatches releases in-memory publication history only after
// the owning producer has durably checkpointed and released those batches.
// It never mutates files, evidence, accounting or batch identity.
func (w *Writer) ForgetFinalizedBatches(n int) error {
	if w == nil || n < 0 || n > len(w.finalized) {
		return errors.New("FI finalized batch retirement count invalid")
	}
	clear(w.finalized[:n])
	w.finalized = w.finalized[n:]
	if len(w.finalized) == 0 { w.finalized = nil }
	return nil
}

func (w *Writer) FinalizedBatches() []FinalizedBatch {
	if w == nil {
		return nil
	}
	result := make([]FinalizedBatch, len(w.finalized))
	copy(result, w.finalized)
	return result
}

func (w *Writer) openBatchForRecord(first int64) error {
 if w.capacity==nil{return w.openBatch()}
 if w.capacityFailed||w.allocation!=nil{return ErrBatchCapacityAuthority}
 return w.openAccountedBatch(first)
}

func (w *Writer) openBatch() error {
	id, err := newBatchID()
	if err != nil {
		return err
	}

	openPath :=
		filepath.Join(
			w.workDir,
			"batch-"+id+".open",
		)

	file, err :=
		os.OpenFile(
			openPath,
			os.O_CREATE|os.O_EXCL|os.O_WRONLY,
			0o600,
		)
	if err != nil {
		return err
	}

	w.file = file
	w.buffer = bufio.NewWriterSize(file, spoolWriteBufferBytes)
	w.openPath = openPath
	w.batchID = id
	w.createdAt = canonicalNow()
	w.count = 0
	w.dataBytes = 0
	w.dataHasher = sha256.New()

	return nil
}

func (w *Writer) finalizeCurrent() error {
 if w.capacityFailed{return ErrBatchCapacityAuthority}
	if w.pending != nil {
		return w.finishPendingBatch()
	}

	if w.file == nil {
		return nil
	}

	if w.count == 0 {
		name := w.openPath

		closeErr :=
			w.file.Close()

		w.file = nil

		removeErr :=
			os.Remove(name)

		settleErr:=w.settleBatchAllocation()
		w.resetCurrent()
		return errors.Join(closeErr,removeErr,settleErr)
	}

	if w.dataHasher == nil {
		return errors.New(
			"FI spool batch hash state is unavailable",
		)
	}

	// Append is not a durable checkpoint. Drain the bounded buffer before
	// syncing, constructing the manifest or making any publication visible.
	if w.buffer == nil { return errors.New("FI spool write buffer unavailable") }
	if err := w.buffer.Flush(); err != nil { return fmt.Errorf("flush FI spool work data: %w",err) }
	if err := w.file.Sync(); err != nil {
		return err
	}

	dataName :=
		"batch-" +
			w.batchID +
			".jsonl"

	workDataPath :=
		filepath.Join(
			w.workDir,
			dataName,
		)

	digest :=
		hex.EncodeToString(
			w.dataHasher.Sum(nil),
		)

	dataBytes :=
		w.dataBytes

	records :=
		w.count

	manifest :=
		Manifest{
			Version:         ManifestVersion,
			BatchID:         w.batchID,
			TargetBatchSize: w.batchSize,
			RecordCount:     records,
			DataBytes:       dataBytes,
			DataSHA256:      digest,
			DataFile:        dataName,
			Collector:       w.collector,
			CreatedAt:       w.createdAt,
			CompletedAt:     canonicalNow(),
		}

	if w.allocation!=nil{
		raw,err:=json.MarshalIndent(manifest,"","  ")
		if err!=nil{return err}
		if len(raw)+1>maxAccountedManifestBytes{return errors.New("FI accounted manifest exceeds reserved bound")}
	}

	manifestName :=
		"batch-" +
			w.batchID +
			".manifest.json"

	workManifestPath :=
		filepath.Join(
			w.workDir,
			manifestName,
		)

	// Establish retry state before closing the completed data file. From this
	// point forward, Close must never lose knowledge of the batch even if a
	// later filesystem or publication operation fails.
	w.pending =
		&preparedBatch{
			openPath:         w.openPath,
			workDataPath:     workDataPath,
			workManifestPath: workManifestPath,
			dataName:         dataName,
			manifestName:     manifestName,
			manifest:         manifest,
		}

	closeErr :=
		w.file.Close()

	w.file = nil
	w.buffer = nil

	if closeErr != nil {
		return fmt.Errorf(
			"close completed FI collector work data: %w",
			closeErr,
		)
	}

	return w.finishPendingBatch()
}

func (w *Writer) publishPreparedBatch(
	workDataPath string,
	workManifestPath string,
	dataName string,
	manifestName string,
	expected Manifest,
) (
	dataPath string,
	manifestPath string,
	returnErr error,
) {
    if w.independent{
        data,manifest,digest,err:=publishIndependentPreparedPair(w.dir,workDataPath,workManifestPath,expected)
        if err!=nil{return "","",err}
        w.pending.manifestSHA256=digest
        return data,manifest,nil
    }
	boundary, err :=
		AcquirePublishBoundary(w.dir)
	if err != nil {
		return "", "", fmt.Errorf(
			"acquire FI spool publish boundary: %w",
			err,
		)
	}

	defer func() {
		returnErr =
			errors.Join(
				returnErr,
				boundary.Close(),
			)
	}()

	dataPath =
		filepath.Join(
			w.dir,
			dataName,
		)

	manifestPath =
		filepath.Join(
			w.dir,
			manifestName,
		)

	// Capture the exact manifest identity before releasing the publication
	// guard. The prepared pair was already independently verified in the
	// work namespace; retry paths verify the matching existing pair too.
	// A delayed baseline checkpoint must not depend on the active spool
	// pathname still existing after FISender atomically rolls it away.
	defer func(){
		if returnErr!=nil{return}
		if w.pending==nil {returnErr=errors.New("missing FI prepared batch identity");return}
		raw,err:=os.ReadFile(manifestPath)
		if err!=nil{returnErr=err;return}
		actual,err:=DecodeManifest(bytes.NewReader(raw))
		if err!=nil{returnErr=err;return}
		if actual!=expected{
			returnErr=errors.New("published FI manifest changed before boundary release")
			return
		}
		digest:=sha256.Sum256(raw)
		w.pending.manifestSHA256=hex.EncodeToString(digest[:])
	}()

	workDataExists, err :=
		recoveryRegularFileExists(
			workDataPath,
		)
	if err != nil {
		return "", "", err
	}

	workManifestExists, err :=
		recoveryRegularFileExists(
			workManifestPath,
		)
	if err != nil {
		return "", "", err
	}

	publishedDataExists, err :=
		recoveryRegularFileExists(
			dataPath,
		)
	if err != nil {
		return "", "", err
	}

	publishedManifestExists, err :=
		recoveryRegularFileExists(
			manifestPath,
		)
	if err != nil {
		return "", "", err
	}

	switch {
	case workDataExists &&
		workManifestExists &&
		!publishedDataExists &&
		!publishedManifestExists:

		if err :=
			verifyExpectedManifestFile(
				workManifestPath,
				expected,
			); err != nil {
			return "", "", err
		}

		if err :=
			durableRename(
				workDataPath,
				dataPath,
			); err != nil {
			return "", "", fmt.Errorf(
				"publish FI batch data: %w",
				err,
			)
		}

		if err :=
			durableRename(
				workManifestPath,
				manifestPath,
			); err != nil {

			rollbackErr :=
				durableRename(
					dataPath,
					workDataPath,
				)

			if rollbackErr != nil {
				return "", "", errors.Join(
					fmt.Errorf(
						"publish FI batch manifest: %w",
						err,
					),
					fmt.Errorf(
						"rollback FI batch data publication: %w",
						rollbackErr,
					),
				)
			}

			return "", "", fmt.Errorf(
				"publish FI batch manifest: %w",
				err,
			)
		}

		return dataPath, manifestPath, nil

	case !workDataExists &&
		workManifestExists &&
		publishedDataExists &&
		!publishedManifestExists:

		// The prior publication reached the data rename but could not restore
		// it to the work directory. Verify the expected batch against that
		// already-published data before committing the manifest.
		if err :=
			verifyExpectedManifestFile(
				workManifestPath,
				expected,
			); err != nil {
			return "", "", err
		}

		if err :=
			verifyPreparedManifestAgainstData(
				expected,
				dataPath,
			); err != nil {
			return "", "", fmt.Errorf(
				"verify interrupted same-writer FI publication: %w",
				err,
			)
		}

		if err :=
			durableRename(
				workManifestPath,
				manifestPath,
			); err != nil {
			return "", "", fmt.Errorf(
				"complete interrupted same-writer FI publication: %w",
				err,
			)
		}

		return dataPath, manifestPath, nil

	case !workDataExists &&
		!workManifestExists &&
		publishedDataExists &&
		publishedManifestExists:

		// Both publication renames completed, but the caller may have observed
		// an error while releasing the publication boundary. Re-establish that
		// these are exactly this writer's expected durable pair.
		if err :=
			verifyExpectedManifestFile(
				manifestPath,
				expected,
			); err != nil {
			return "", "", err
		}

		verification, err :=
			VerifyManifest(
				manifestPath,
			)
		if err != nil {
			return "", "", fmt.Errorf(
				"verify already-published same-writer FI batch: %w",
				err,
			)
		}

		if !verification.Verified {
			return "", "", errors.New(
				"already-published same-writer FI batch did not verify",
			)
		}

		return dataPath, manifestPath, nil

	default:
		return "", "", fmt.Errorf(
			"FI prepared publication has inconsistent retry state: work_data=%t work_manifest=%t published_data=%t published_manifest=%t",
			workDataExists,
			workManifestExists,
			publishedDataExists,
			publishedManifestExists,
		)
	}
}

func requirePublicationPathAbsent(
	path string,
) error {
	_, err :=
		os.Lstat(path)

	switch {
	case errors.Is(
		err,
		os.ErrNotExist,
	):
		return nil

	case err != nil:
		return fmt.Errorf(
			"inspect FI publication destination %q: %w",
			path,
			err,
		)

	default:
		return fmt.Errorf(
			"FI publication destination already exists: %q",
			path,
		)
	}
}

func (w *Writer) resetCurrent() {
	w.buffer = nil
	w.openPath = ""
	w.batchID = ""
	w.createdAt = ""
	w.count = 0
	w.dataBytes = 0
	w.dataHasher = nil
}

func VerifyManifest(manifestPath string) (Verification, error) {
	file, err := os.Open(manifestPath)
	if err != nil {
		return Verification{}, err
	}
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		file.Close()
		return Verification{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		file.Close()
		return Verification{}, errors.New("manifest contains trailing data")
	}
	if err := file.Close(); err != nil {
		return Verification{}, err
	}
	if err := validateManifest(manifest); err != nil {
		return Verification{}, err
	}

	dataPath := filepath.Join(filepath.Dir(manifestPath), manifest.DataFile)
	digest, dataBytes, records, err := inspectDataFile(dataPath)
	if err != nil {
		return Verification{}, err
	}
	if digest != manifest.DataSHA256 {
		return Verification{}, ErrBatchHashMismatch
	}
	if dataBytes != manifest.DataBytes {
		return Verification{}, ErrBatchSizeMismatch
	}
	if records != manifest.RecordCount {
		return Verification{}, ErrBatchCountMismatch
	}
	return Verification{Verified: true, DataPath: dataPath, Manifest: manifest}, nil
}

func validateManifest(value Manifest) error {
	if value.Version != ManifestVersion || value.BatchID == "" || value.TargetBatchSize <= 0 ||
		value.RecordCount <= 0 || value.RecordCount > value.TargetBatchSize || value.DataBytes <= 0 ||
		!validSHA256(value.DataSHA256) || value.DataFile == "" || value.CreatedAt == "" || value.CompletedAt == "" {
		return errors.New("invalid FI batch manifest")
	}
	if filepath.Base(value.DataFile) != value.DataFile || strings.ContainsAny(value.DataFile, `/\\`) {
		return errors.New("manifest data_file must be a local base filename")
	}
	if value.DataFile != "batch-"+value.BatchID+".jsonl" {
		return errors.New("manifest data_file does not match batch_id")
	}
	if value.Collector.ExecutablePath == "" || !validSHA256(value.Collector.ExecutableSHA256) {
		return errors.New("invalid manifest collector identity")
	}
	return nil
}

func writeManifest(path string, value Manifest) error {
	tempPath := path + ".open"
	file, err := os.OpenFile(tempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	keep := true
	defer func() {
		if keep {
			_ = file.Close()
			_ = os.Remove(tempPath)
		}
	}()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	verification, err := VerifyManifest(tempPath)
	if err != nil {
		return fmt.Errorf("verify unpublished FI batch manifest: %w", err)
	}
	if !verification.Verified {
		return errors.New("unpublished FI batch manifest did not verify")
	}
	if err := durableRename(tempPath, path); err != nil {
		return err
	}
	keep = false
	return nil
}

func inspectDataFile(path string) (string, int64, int, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, 0, err
	}
	defer file.Close()

	hasher := sha256.New()
	buffer := make([]byte, 128*1024)
	var total int64
	records := 0
	var last byte
	for {
		n, readErr := file.Read(buffer)
		if n > 0 {
			chunk := buffer[:n]
			if _, err := hasher.Write(chunk); err != nil {
				return "", 0, 0, err
			}
			total += int64(n)
			records += bytes.Count(chunk, []byte{'\n'})
			last = chunk[len(chunk)-1]
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", 0, 0, readErr
		}
	}
	if total == 0 || last != '\n' {
		return "", 0, 0, errors.New("batch data is empty or missing final newline")
	}
	return hex.EncodeToString(hasher.Sum(nil)), total, records, nil
}

func newBatchID() (string, error) {
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(random[:]), nil
}

func canonicalNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func validSHA256(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
