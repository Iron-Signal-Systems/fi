// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

    "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

const (
	Version1  = "1.0"
	Version11 = "1.1"
)

type CollectorSettings struct {
    USNMode string
    USNCaptureMaxBytes uint64
    USNCaptureMinFreeBytes uint64
    USNCaptureEvery time.Duration
    USNObservationEvery time.Duration
    USNObservationMaxObjectsPerSegment int
    USNProcessingEvery time.Duration
	CollectionEvery        time.Duration
	SupportingRefreshEvery time.Duration
	USNEvery               time.Duration
	WindowsSecurityEvery   time.Duration
}

// DefaultBaselineCPUMaxPercent is retained for legacy configuration round trips.
// It is NOT an active CPU limit during the uncapped development measurement phase.
const DefaultBaselineCPUMaxPercent = 50
// DefaultBaselineWorkers is the per-process observe/hash/verify concurrency.
// No FI-enforced CPU quota applies during development characterization.
const DefaultBaselineWorkers = 8
const MaxBaselineWorkers = 32

type BaselineSettings struct {
    MaxCPUPercent int // Legacy parsed value; not enforced in uncapped development.
    Workers int // Common default when a lane override is omitted.
    GovernedWorkers int
    ServerWorkers int
}

type Config struct {
	VersionID     string
	GovernedRoots []string
    RootBaselines []GovernedRootBaseline
    Baseline      BaselineSettings
    ProducerResources ProducerResourceSettings
    BoundedStorage BoundedStorageSettings
	Collector     CollectorSettings
	Receiver      ReceiverSettings
	CRLAPI CRLAPISettings
	Sender        SenderSettings
	Source        SourceSettings
	Spool         SpoolSettings
	Storage       StorageSettings
	Troubleshoot  TroubleshootSettings
}

// GovernedRootBaseline is OPERATOR-READABLE STATUS, not original NTFS
// evidence. A root must have a separately verified one-shot evaluation
// completion record before an operator can rely upon Baseline=true.
type GovernedRootBaseline struct {
    Root string
    Baseline bool
    BaselineDate string
    BaselineCompletion string
}

type ReceiverSettings struct {
	Address string
	Name    string
	Timeout time.Duration
}

type SenderSettings struct {
	GenerationInterval        time.Duration
	GenerationMaxEncodedBytes uint64
	GenerationTransferTimeout time.Duration
	PollInterval              time.Duration
	RecoveryThresholdBytes    uint64
	RecoveryTimeout           time.Duration
	RetryBackoff              time.Duration
}

type SourceSettings struct {
	ID string
}

type SpoolSettings struct {
	MaxBatchRecords  int
	MaxRecordBytes   int64
	TargetBatchBytes int64
}

const IndependentStorageLayout = "independent-v1"

type StorageSettings struct {
    Layout string
    IndependentWriters IndependentWriterSettings
    CustodyRoot string
    InstallRoot string
    DataRoot string
    RetainedInventory string // canonical installer-derived native directory inventory
    USNCaptureDir string
	SpoolDir string
	StageDir string
	StateDir string
}

// IndependentWriterSettings holds the exact AD-verified primary account SIDs
// published by the privileged installer in the protected operational config.
type IndependentWriterSettings struct {
    Server, Governed, USN, Sender string
    Security string
    GovernedObservation string
}

func (s IndependentWriterSettings) Validate() error {
    seen:=map[string]bool{}
    writers:=[]string{s.Server,s.Governed,s.USN,s.Sender}
    if s.Security!=""{writers=append(writers,s.Security)}
    if s.GovernedObservation!=""{
        if s.Security==""{return errors.New("FI observation SID requires bounded Security identity")}
        writers=append(writers,s.GovernedObservation)
    }
    for _,sid:=range writers{
        parts:=strings.Split(sid,"-")
        if len(parts)!=8||strings.Join(parts[:4],"-")!="S-1-5-21"||seen[sid]{
            return errors.New("independent custody requires distinct canonical domain account SIDs")
        }
        for _,part:=range parts[4:]{
            n,err:=strconv.ParseUint(part,10,32)
            if err!=nil||strconv.FormatUint(n,10)!=part{
                return errors.New("independent custody writer SID is not canonical")
            }
        }
        seen[sid]=true
    }
    return nil
}

// ValidateForProducers requires an exact native writer inventory rather than
// treating an optional Security SID as implicit runtime activation.
func(s IndependentWriterSettings)ValidateForProducers(four bool)error{
    if err:=s.Validate();err!=nil{return err}
    if s.GovernedObservation!=""{return errors.New("FI five-producer identity inventory requires explicit validation")}
    if four!=(s.Security!=""){return errors.New("FI producer inventory and Security writer identity disagree")}
    return nil
}

// ValidateFiveProducers requires all six custody writer accounts (five
// producers and sender), without an alias to another primary identity.
func(s IndependentWriterSettings)ValidateFiveProducers()error{
 if err:=s.Validate();err!=nil{return err}
 if s.Security==""||s.GovernedObservation==""{return errors.New("FI five-producer writer inventory incomplete")}
 return nil
}

// IndependentProducerLayout is the canonical role projection. The existing
// three-producer config is unchanged; only explicit four-producer resource
// authority selects the new inventory. Parse still gates runtime activation.
func(c Config)IndependentProducerLayout()(ficustody.IndependentLayout,error){
    if c.ProducerResources.Configured(){
        if c.Storage.Layout!=IndependentStorageLayout{return ficustody.IndependentLayout{},errors.New("FI adaptive producers require independent custody")}
        if c.ProducerResources.FiveProducerConfigured(){
            if !c.BoundedStorage.FiveProducerConfigured(){return ficustody.IndependentLayout{},errors.New("FI observation storage contract missing")}
            return ficustody.NewFiveProducerWindowsLayout(c.Storage.CustodyRoot)
        }
        return ficustody.NewFourProducerWindowsLayout(c.Storage.CustodyRoot)
    }
    return ficustody.NewIndependentWindowsLayout(c.Storage.CustodyRoot)
}

type TroubleshootSettings struct {
	AllowCollectorCLIOverride bool
	AllowSenderCLIOverride    bool
	AllowStorageCLIOverride   bool
	AllowTrustCLIOverride     bool
	Enabled                   bool
}

// Load reads and validates one FI configuration file.
func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open FI config: %w", err)
	}
	defer file.Close()

	value, err := Parse(file)
	if err != nil {
		return Config{}, fmt.Errorf("parse FI config %q: %w", path, err)
	}
	return value, nil
}

// Parse reads FI configuration version 1.0 or 1.1.
//
// Version 1.0 remains accepted for compatibility and contains only
// version_id plus one or more governed_root directives.
//
// Version 1.1 adds strict operational settings. The first meaningful line
// remains "version_id: <version>". governed_root continues to use ":" so
// repeated roots remain human-readable. Operational settings use "=".
// Unknown and duplicate settings fail closed.
func Parse(reader io.Reader) (Config,error){
 return parse(reader,false)
}

// ParseDeploymentProposal is installer-only. A proposal for a fresh
// independent installation specifies the canonical layout but MUST NOT
// contain writer SIDs. Those are derived from AD after the single approval.
// Load and Parse remain strict runtime admission functions.
func ParseDeploymentProposal(reader io.Reader)(Config,error){
 return parse(reader,true)
}

func parse(reader io.Reader,deployment bool) (Config, error) {
 value,err:=parseValidated(reader,deployment)
 if err!=nil{return Config{},err}
 // Retain the operational activation gate until the native integration
 // review completes. The internal validator is exercised by unit tests.
 if value.ProducerResources.FiveProducerConfigured(){return Config{},errors.New("FI five-producer activation is not yet integrated")}
 return value,nil
}

func parseValidated(reader io.Reader,deployment bool) (Config, error) {
	if reader == nil {
		return Config{}, errors.New("reader is required")
	}

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 1024*1024)

	var value Config
	seenVersion := false
	seenRoots := make(map[string]struct{})
	seenSettings := make(map[string]struct{})
	lineNumber := 0
    activeRoot := -1
    rootSettings := make([]map[string]bool,0)

	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()
		if lineNumber == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if !seenVersion {
			key, rawValue, ok := strings.Cut(line, ":")
			if !ok {
				return Config{}, fmt.Errorf("line %d: first directive must be version_id", lineNumber)
			}
			key = strings.TrimSpace(key)
			rawValue = strings.TrimSpace(rawValue)
			if key != "version_id" {
				return Config{}, fmt.Errorf("line %d: first directive must be version_id", lineNumber)
			}
			switch rawValue {
			case Version1, Version11:
				value.VersionID = rawValue
			default:
				return Config{}, fmt.Errorf("line %d: unsupported version_id %q", lineNumber, rawValue)
			}
			seenVersion = true
			continue
		}

		if strings.HasPrefix(line, "version_id") {
			if key, _, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "version_id" {
				return Config{}, fmt.Errorf("line %d: duplicate version_id", lineNumber)
			}
		}

		if key, rawValue, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "governed_root" {
			rawValue = strings.TrimSpace(rawValue)
			if rawValue == "" {
				return Config{}, fmt.Errorf("line %d: governed_root path is required", lineNumber)
			}
			if err := validateWindowsPath(rawValue); err != nil {
				return Config{}, fmt.Errorf("line %d: governed_root: %w", lineNumber, err)
			}
			rootKey := governedRootKey(rawValue)
			if _, exists := seenRoots[rootKey]; exists {
				return Config{}, fmt.Errorf("line %d: duplicate governed_root %q", lineNumber, rawValue)
			}
			seenRoots[rootKey] = struct{}{}
			value.GovernedRoots = append(value.GovernedRoots, rawValue)
            value.RootBaselines=append(value.RootBaselines,GovernedRootBaseline{Root:rawValue})
            rootSettings=append(rootSettings,map[string]bool{})
            activeRoot=len(value.GovernedRoots)-1
			continue
		}

        // The two optional root-local fields belong only to the most recent
        // governed_root directive. They cannot appear on their own or twice.
        if key,rawValue,ok:=strings.Cut(line,":");ok &&
            (strings.TrimSpace(key)=="baseline"||strings.TrimSpace(key)=="baselineDate"||strings.TrimSpace(key)=="baselineCompletion"){
            key=strings.TrimSpace(key)
            rawValue=strings.TrimSpace(stripInlineComment(rawValue))
            if value.VersionID!=Version11 || activeRoot<0{
                return Config{},fmt.Errorf("line %d: %s requires a version 1.1 governed_root",lineNumber,key)
            }
            if rootSettings[activeRoot][key]{
                return Config{},fmt.Errorf("line %d: duplicate %s for governed root %q",lineNumber,key,value.GovernedRoots[activeRoot])
            }
            rootSettings[activeRoot][key]=true
            if key=="baseline"{
                status,err:=parseBool(key,rawValue)
                if err!=nil{return Config{},fmt.Errorf("line %d: %w",lineNumber,err)}
                value.RootBaselines[activeRoot].Baseline=status
            }else if key=="baselineDate"{
                if rawValue==""{return Config{},fmt.Errorf("line %d: baselineDate requires a value",lineNumber)}
                if rawValue!="never" {
                    // Unambiguous RFC3339 UTC is mandatory for evidence times.
                    parsed,err:=time.Parse(time.RFC3339,rawValue)
                    if err!=nil||parsed.Location()!=time.UTC || !strings.HasSuffix(rawValue,"Z"){
                        return Config{},fmt.Errorf("line %d: baselineDate must be never or UTC RFC3339 (2026-11-12T12:12:23Z)",lineNumber)
                    }
                }
                value.RootBaselines[activeRoot].BaselineDate=rawValue
            }else{
                // This is the digest of the verified immutable completion
                // receipt, never an inferred hash of a changing file tree.
                if rawValue!="never" && !validBaselineCompletionHash(rawValue){
                    return Config{},fmt.Errorf("line %d: baselineCompletion must be never or sha256:<64 lowercase hex digits>",lineNumber)
                }
                value.RootBaselines[activeRoot].BaselineCompletion=rawValue
            }
            continue
        }

		if value.VersionID == Version1 {
			key := line
			if before, _, ok := strings.Cut(line, ":"); ok {
				key = strings.TrimSpace(before)
			}
			return Config{}, fmt.Errorf("line %d: unknown directive %q", lineNumber, key)
		}

		key, rawValue, ok := strings.Cut(line, "=")
		if !ok {
			return Config{}, fmt.Errorf("line %d: expected operational setting followed by '='", lineNumber)
		}
		key = strings.TrimSpace(key)
		rawValue = strings.TrimSpace(stripInlineComment(rawValue))
		if key == "" {
			return Config{}, fmt.Errorf("line %d: setting name is required", lineNumber)
		}
		if rawValue == "" {
			return Config{}, fmt.Errorf("line %d: %s value is required", lineNumber, key)
		}
		if _, exists := seenSettings[key]; exists {
			return Config{}, fmt.Errorf("line %d: duplicate setting %q", lineNumber, key)
		}
		seenSettings[key] = struct{}{}

		if err := assignSetting(&value, key, rawValue); err != nil {
			return Config{}, fmt.Errorf("line %d: %w", lineNumber, err)
		}
	}

	if err := scanner.Err(); err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if !seenVersion {
		return Config{}, errors.New("version_id is required")
	}
	if len(value.GovernedRoots) == 0 {
		return Config{}, errors.New("at least one governed_root is required")
	}
    if value.VersionID==Version11 {
        // volume-source-v1 is unreleased and has no predecessor format to
        // migrate. Every governed root must declare all lifecycle fields.
        if value.Collector.USNMode=="volume-source-v1"{
            for i,meta:=range value.RootBaselines{
                for _,field:=range []string{"baseline","baselineDate","baselineCompletion"}{
                    if !rootSettings[i][field]{
                        return Config{},fmt.Errorf("governed_root %q missing required %s field",meta.Root,field)
                    }
                }
            }
        }
        for i,meta:=range value.RootBaselines{
            if meta.Baseline{
                if !rootSettings[i]["baselineDate"] || meta.BaselineDate=="never" ||
                    !rootSettings[i]["baselineCompletion"] || !validBaselineCompletionHash(meta.BaselineCompletion){
                    return Config{},fmt.Errorf("governed_root %q baseline=true requires verified completion date and SHA-256 receipt reference",meta.Root)
                }
            }else if (meta.BaselineDate!=""&&meta.BaselineDate!="never") ||
                (meta.BaselineCompletion!=""&&meta.BaselineCompletion!="never"){
                return Config{},fmt.Errorf("governed_root %q baseline=false cannot claim completed baseline evidence",meta.Root)
            }
            if meta.BaselineDate==""{value.RootBaselines[i].BaselineDate="never"}
            if meta.BaselineCompletion==""{value.RootBaselines[i].BaselineCompletion="never"}
        }
        if err := validateVersion11(&value, seenSettings,deployment); err != nil {
			return Config{}, err
		}
	}
    // Do not permit a partially integrated fifth producer to enter either
    // installer mutation or runtime. Remove this gate only with complete
    // native service, sender and retirement activation.
    if value.ProducerResources.FiveProducerConfigured()||value.BoundedStorage.FiveProducerConfigured()||value.Storage.IndependentWriters.GovernedObservation!=""{
        if err:=validateFiveProducerActivationContract(&value,deployment);err!=nil{return Config{},fmt.Errorf("FI five-producer activation: %w",err)}
    }
    if err:=value.ProducerResources.ServiceCPU.Validate();err!=nil{return Config{},err}
    if value.ProducerResources.ServiceCPU!=(ServiceCPUSettings{})&&value.VersionID!=Version11{return Config{},errors.New("FI service CPU controls require configuration version 1.1")}
    if err:=validateProducerResources(&value,seenSettings,deployment);err!=nil{return Config{},err}
    if err:=validateBoundedStorage(&value,deployment);err!=nil{return Config{},err}
    if deployment{
        if err:=value.CRLAPI.ValidateDeployment();err!=nil{return Config{},err}
    }else{
        if err:=value.CRLAPI.Validate();err!=nil{return Config{},err}
    }
    if !deployment&&value.Storage.Layout==IndependentStorageLayout{
        if err:=validateConfiguredWriterInventory(value);err!=nil{return Config{},err}
    }
	return value, nil
}

func assignSetting(value *Config, key string, rawValue string) error {
    if handled,err:=assignCRLAPISetting(&value.CRLAPI,key,rawValue);handled{return err}
    if handled,err:=assignProducerResourceSetting(&value.ProducerResources,key,rawValue);handled{return err}
    if handled,err:=assignBoundedStorageSetting(&value.BoundedStorage,key,rawValue);handled{return err}
	switch key {
    case "baseline.max_cpu_percent":
        percent,err:=strconv.ParseUint(rawValue,10,32)
        if err!=nil || percent<1 || percent>100{
            return fmt.Errorf("%s must be an integer from 1 to 100",key)
        }
        value.Baseline.MaxCPUPercent=int(percent)
    case "baseline.workers", "baseline.governed_workers", "baseline.server_workers":
        count,err:=strconv.ParseUint(rawValue,10,32)
        if err!=nil || count<1 || count>MaxBaselineWorkers {
            return fmt.Errorf("%s must be an integer from 1 to %d",key,MaxBaselineWorkers)
        }
        switch key {
        case "baseline.workers":
            value.Baseline.Workers=int(count)
        case "baseline.governed_workers":
            value.Baseline.GovernedWorkers=int(count)
        case "baseline.server_workers":
            value.Baseline.ServerWorkers=int(count)
        }
	case "collector.collection_every":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Collector.CollectionEvery = duration
	case "collector.supporting_refresh_every":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Collector.SupportingRefreshEvery = duration
	case "collector.usn_mode":
        if rawValue!="legacy" && rawValue!="volume-source-v1" {
            return fmt.Errorf("%s must be legacy or volume-source-v1",key)
        }
        value.Collector.USNMode=rawValue
    case "collector.usn_observation_every":
        period,err:=parsePositiveDuration(key,rawValue)
        if err!=nil{return err}
        value.Collector.USNObservationEvery=period
    case "collector.usn_observation_max_objects_per_segment":
        count,err:=strconv.ParseInt(rawValue,10,32)
        if err!=nil||count<1||count>65536{
            return fmt.Errorf("%s must be a positive bounded integer <=65536",key)
        }
        value.Collector.USNObservationMaxObjectsPerSegment=int(count)
    case "collector.usn_capture_every":
        every,err:=parsePositiveDuration(key,rawValue)
        if err!=nil{return err}
        value.Collector.USNCaptureEvery=every
    case "collector.usn_capture_min_free_bytes":
        reserve,err:=parsePositiveUint64(key,rawValue)
        if err!=nil{return err}
        value.Collector.USNCaptureMinFreeBytes=reserve
    case "collector.usn_capture_max_bytes":
        bytes,err:=parsePositiveUint64(key,rawValue)
        if err!=nil{return err}
        value.Collector.USNCaptureMaxBytes=bytes
    case "collector.usn_processing_every":
        every,err:=parsePositiveDuration(key,rawValue)
        if err!=nil{return err}
        value.Collector.USNProcessingEvery=every
	case "collector.usn_every":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Collector.USNEvery = duration
	case "collector.windows_security_every":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Collector.WindowsSecurityEvery = duration
	case "receiver.address":
		value.Receiver.Address = rawValue
	case "receiver.name":
		value.Receiver.Name = rawValue
	case "receiver.timeout":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Receiver.Timeout = duration
	case "sender.generation_interval":
		duration, err := ParseOperationalDuration(rawValue)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if duration < 0 {
			return fmt.Errorf("%s cannot be negative", key)
		}
		value.Sender.GenerationInterval = duration
	case "sender.generation_max_encoded_bytes":
		number, err := parsePositiveUint64(key, rawValue)
		if err != nil {
			return err
		}
		value.Sender.GenerationMaxEncodedBytes = number
	case "sender.generation_transfer_timeout":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Sender.GenerationTransferTimeout = duration
	case "sender.poll_interval":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Sender.PollInterval = duration
	case "sender.recovery_threshold_bytes":
		number, err := parseUint64(key, rawValue)
		if err != nil {
			return err
		}
		value.Sender.RecoveryThresholdBytes = number
	case "sender.recovery_timeout":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Sender.RecoveryTimeout = duration
	case "sender.retry_backoff":
		duration, err := parsePositiveDuration(key, rawValue)
		if err != nil {
			return err
		}
		value.Sender.RetryBackoff = duration
	case "source.id":
		value.Source.ID = rawValue
	case "spool.max_batch_records":
		number, err := strconv.ParseInt(rawValue, 10, 32)
		if err != nil || number <= 0 {
			return fmt.Errorf("%s must be a positive base-10 integer", key)
		}
		value.Spool.MaxBatchRecords = int(number)
	case "spool.max_record_bytes":
		number, err := parsePositiveUint64(key, rawValue)
		if err != nil || number > uint64(1<<63-1) {
			return fmt.Errorf("%s must be a positive storage size within signed 64-bit range", key)
		}
		value.Spool.MaxRecordBytes = int64(number)
	case "spool.target_batch_bytes":
		number, err := parsePositiveUint64(key, rawValue)
		if err != nil || number > uint64(1<<63-1) {
			return fmt.Errorf("%s must be a positive storage size within signed 64-bit range", key)
		}
		value.Spool.TargetBatchBytes = int64(number)
	case "storage.layout":
        if rawValue!=IndependentStorageLayout{return fmt.Errorf("unknown FI storage layout %q",rawValue)}
        value.Storage.Layout=rawValue
    case "storage.server_writer_sid":
        value.Storage.IndependentWriters.Server=rawValue
    case "storage.governed_writer_sid":
        value.Storage.IndependentWriters.Governed=rawValue
    case "storage.usn_writer_sid":
        value.Storage.IndependentWriters.USN=rawValue
    case "storage.sender_writer_sid":
        value.Storage.IndependentWriters.Sender=rawValue
    case "storage.security_writer_sid":
        value.Storage.IndependentWriters.Security=rawValue
    case "storage.governed_observation_writer_sid":
        value.Storage.IndependentWriters.GovernedObservation=rawValue
    case "storage.retained_roots":
        if _,err:=DecodeRetainedInventory(rawValue);err!=nil{return fmt.Errorf("%s: %w",key,err)}
        value.Storage.RetainedInventory=rawValue
    case "storage.install_root", "storage.data_root":
        if err:=validateWindowsPath(rawValue);err!=nil{return fmt.Errorf("%s: %w",key,err)}
        if key=="storage.install_root"{value.Storage.InstallRoot=rawValue}else{value.Storage.DataRoot=rawValue}
    case "storage.custody_root":
        if err:=validateWindowsPath(rawValue);err!=nil{return fmt.Errorf("%s: %w",key,err)}
        value.Storage.CustodyRoot=rawValue
	case "storage.usn_capture_dir":
        if err:=validateWindowsPath(rawValue);err!=nil{return fmt.Errorf("%s: %w",key,err)}
        value.Storage.USNCaptureDir=rawValue
	case "storage.spool_dir":
		if err := validateWindowsPath(rawValue); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		value.Storage.SpoolDir = rawValue
	case "storage.stage_dir":
		if err := validateWindowsPath(rawValue); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		value.Storage.StageDir = rawValue
	case "storage.state_dir":
		if err := validateWindowsPath(rawValue); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		value.Storage.StateDir = rawValue
	case "troubleshoot.allow_collector_cli_override":
		parsed, err := parseBool(key, rawValue)
		if err != nil {
			return err
		}
		value.Troubleshoot.AllowCollectorCLIOverride = parsed
	case "troubleshoot.allow_sender_cli_override":
		parsed, err := parseBool(key, rawValue)
		if err != nil {
			return err
		}
		value.Troubleshoot.AllowSenderCLIOverride = parsed
	case "troubleshoot.allow_storage_cli_override":
		parsed, err := parseBool(key, rawValue)
		if err != nil {
			return err
		}
		value.Troubleshoot.AllowStorageCLIOverride = parsed
	case "troubleshoot.allow_trust_cli_override":
		parsed, err := parseBool(key, rawValue)
		if err != nil {
			return err
		}
		value.Troubleshoot.AllowTrustCLIOverride = parsed
	case "troubleshoot.enabled":
		parsed, err := parseBool(key, rawValue)
		if err != nil {
			return err
		}
		value.Troubleshoot.Enabled = parsed
	default:
		return fmt.Errorf("unknown setting %q", key)
	}
	return nil
}

func validBaselineCompletionHash(value string) bool {
    const prefix="sha256:"
    if !strings.HasPrefix(value,prefix) || len(value)!=len(prefix)+64{return false}
    for _,ch:=range value[len(prefix):]{
        if !((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f')){return false}
    }
    return true
}

func governedRootKey(path string) string {
	key := strings.TrimRight(path, "\\")
	if len(key) == 2 && key[1] == ':' {
		key += "\\"
	}
	return strings.ToLower(key)
}

func isASCIILetter(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}

func parseBool(name string, value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", name)
	}
}

func parsePositiveDuration(name string, value string) (time.Duration, error) {
	duration, err := ParseOperationalDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if duration <= 0 {
		return 0, fmt.Errorf("%s must be greater than zero", name)
	}
	return duration, nil
}

func parsePositiveUint64(name string, value string) (uint64, error) {
	number, err := parseUint64(name, value)
	if err != nil {
		return 0, err
	}
	if number == 0 {
		return 0, fmt.Errorf("%s must be greater than zero", name)
	}
	return number, nil
}

func parseUint64(name string, value string) (uint64, error) {
	number, err := ParseStorageSize(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return number, nil
}

func stripInlineComment(value string) string {
	for index, current := range value {
		if current != '#' {
			continue
		}
		if index == 0 {
			return ""
		}
		previous := value[index-1]
		if previous == ' ' || previous == '\t' {
			return strings.TrimSpace(value[:index])
		}
	}
	return strings.TrimSpace(value)
}

func validateVersion11(value *Config, seen map[string]struct{}, deployment ...bool) error {
    if _,ok:=seen["baseline.max_cpu_percent"];!ok {
        value.Baseline.MaxCPUPercent=DefaultBaselineCPUMaxPercent
    }
    if _,ok:=seen["baseline.workers"];!ok{
        value.Baseline.Workers=DefaultBaselineWorkers
    }
    if _,ok:=seen["baseline.governed_workers"];!ok{
        value.Baseline.GovernedWorkers=value.Baseline.Workers
    }
    if _,ok:=seen["baseline.server_workers"];!ok{
        value.Baseline.ServerWorkers=value.Baseline.Workers
    }
	required := []string{
		"collector.collection_every",
		"collector.supporting_refresh_every",
		"collector.usn_every",
		"collector.windows_security_every",
		"receiver.address",
		"receiver.name",
		"receiver.timeout",
		"sender.generation_interval",
		"sender.generation_max_encoded_bytes",
		"sender.generation_transfer_timeout",
		"sender.poll_interval",
		"sender.retry_backoff",
		"source.id",
		"spool.max_batch_records",
		"spool.max_record_bytes",
		"spool.target_batch_bytes",
		"storage.spool_dir",
		"storage.stage_dir",
		"storage.state_dir",
	}
	for _, key := range required {
		if _, ok := seen[key]; !ok {
			return fmt.Errorf("%s is required for version_id %s", key, Version11)
		}
	}

	if _, ok := seen["sender.recovery_timeout"]; !ok {
		value.Sender.RecoveryTimeout = 2 * time.Hour
	}
	// Omitted USN mode is the exact legacy v1.1 wire/configuration default.
    // Do not normalize it to a nonempty string: installer approval requires
    // lossless round-tripping of the original immutable config values.
    if value.Collector.USNMode=="volume-source-v1" {
        // Unreleased volume-source-v1 uses one strict, current configuration.
        // Missing per-root lifecycle fields are invalid, not a migration case.
        for _,meta:=range value.RootBaselines{
            if meta.BaselineDate==""||meta.BaselineCompletion==""{
                return fmt.Errorf("volume-source-v1 governed root %q must explicitly configure baseline, baselineDate and baselineCompletion",meta.Root)
            }
        }
        for _,key:=range []string{"storage.usn_capture_dir",
            "collector.usn_capture_max_bytes","collector.usn_capture_min_free_bytes",
            "collector.usn_capture_every",
            "collector.usn_processing_every",
            "collector.usn_observation_every",
            "collector.usn_observation_max_objects_per_segment"} {
            if _,ok:=seen[key];!ok{return fmt.Errorf("%s required for volume-source-v1",key)}
        }
        if value.Collector.USNCaptureEvery>time.Second {
            return errors.New("volume source raw journal polling may not exceed 1s; legacy 10m USN interval is unsafe under sustained change")
        }
        if value.Collector.USNMode=="volume-source-v1" && value.Storage.CustodyRoot=="" {
            return errors.New("volume-source-v1 requires a declared single FI custody root")
        }
        if value.Storage.Layout==IndependentStorageLayout{
            proposal:=len(deployment)==1&&deployment[0]
            if proposal{
                for _,key:=range []string{"storage.server_writer_sid","storage.governed_writer_sid","storage.usn_writer_sid","storage.sender_writer_sid","storage.security_writer_sid","storage.governed_observation_writer_sid"}{
                    if _,ok:=seen[key];ok{return errors.New("deployment proposal must not supply runtime writer SIDs")}
                }
            }
            if err:=validateIndependentStorage(value.Storage,proposal);err!=nil{return err}
        }else if value.Storage.CustodyRoot!=""{
            layout,err:=ficustody.NewWindowsLayout(value.Storage.CustodyRoot)
            if err!=nil{return fmt.Errorf("storage.custody_root: %w",err)}
            if err:=layout.VerifyConfiguredWriters(value.Storage.USNCaptureDir,
                value.Storage.SpoolDir,value.Storage.StageDir,value.Storage.StateDir);err!=nil{
                return fmt.Errorf("single-root FI custody: %w",err)
            }
        }
        queue:=strings.ToLower(strings.TrimRight(value.Storage.USNCaptureDir,"\\"))
        spool:=strings.ToLower(strings.TrimRight(value.Storage.SpoolDir,"\\"))
        stage:=strings.ToLower(strings.TrimRight(value.Storage.StageDir,"\\"))
        if queue==spool || strings.HasPrefix(queue,spool+"\\") ||
            spool==queue || strings.HasPrefix(spool,queue+"\\") ||
            queue==stage || strings.HasPrefix(queue,stage+"\\") ||
            stage==queue || strings.HasPrefix(stage,queue+"\\") {
            return errors.New("volume USN capture custody must be separate from FI spool and stage directories")
        }
    } else if value.Storage.CustodyRoot!="" || value.Storage.USNCaptureDir!="" || value.Collector.USNCaptureMaxBytes!=0 ||
        value.Collector.USNProcessingEvery!=0 ||
        value.Collector.USNCaptureEvery!=0 ||
        value.Collector.USNCaptureMinFreeBytes!=0 ||
        value.Collector.USNObservationEvery!=0 ||
        value.Collector.USNObservationMaxObjectsPerSegment!=0 {
        return errors.New("volume USN capture settings require collector.usn_mode=volume-source-v1")
    }
    if value.Storage.RetainedInventory!=""{
        if value.Storage.Layout!=IndependentStorageLayout{return errors.New("retained FI inventory requires independent custody")}
        if err:=ValidateRetainedInventoryScope(value.Storage.RetainedInventory,value.GovernedRoots);err!=nil{return err}
    }
    // Program/data roots are installer-derived, not operator-provided exclusions.
    if value.Storage.InstallRoot!=""||value.Storage.DataRoot!=""{
        if len(deployment)==1&&deployment[0]{return errors.New("deployment proposal must not supply installed FI program/data roots")}
        if value.Storage.Layout!=IndependentStorageLayout||value.Storage.InstallRoot==""||value.Storage.DataRoot==""||strings.EqualFold(value.Storage.InstallRoot,value.Storage.DataRoot){return errors.New("installed FI self-exclusion requires distinct program/data roots and independent custody")}
        for _,root:=range []string{value.Storage.InstallRoot,value.Storage.DataRoot}{
            if !strings.HasSuffix(strings.ToLower(root),`\fi`){return errors.New("installed FI program/data root must be an exact FI directory")}
        }
    }
    if value.Storage.Layout!="" {
        if value.Collector.USNMode!="volume-source-v1"||value.Storage.Layout!=IndependentStorageLayout{
            return errors.New("independent custody requires the reviewed volume-source-v1 mode")
        }
    }else if value.Storage.IndependentWriters!=(IndependentWriterSettings{}){
        return errors.New("independent writer identities require explicit independent storage layout")
    }
	if value.Sender.RecoveryThresholdBytes != 0 && value.Sender.RecoveryTimeout <= 0 {
		return errors.New("sender.recovery_timeout must be greater than zero when recovery is enabled")
	}
	if strings.TrimSpace(value.Source.ID) == "" ||
		strings.ContainsAny(value.Source.ID, `/\\`) ||
		value.Source.ID == "." ||
		value.Source.ID == ".." {
		return errors.New("source.id is invalid")
	}
	if _, _, err := net.SplitHostPort(value.Receiver.Address); err != nil {
		return fmt.Errorf("receiver.address must be host:port: %w", err)
	}
	if strings.TrimSpace(value.Receiver.Name) == "" {
		return errors.New("receiver.name is required")
	}
	if value.Spool.MaxRecordBytes < 1 || value.Spool.TargetBatchBytes < 1 {
		return errors.New("spool byte limits must be greater than zero")
	}
	return nil
}

// The common config exposes only canonical defaults; every actual producer
// derives its complete owned paths from the root. A sender never treats
// the common server spool as authority for the other two producer queues.
func validateIndependentStorage(value StorageSettings,proposal ...bool)error{
    if len(proposal)!=1||!proposal[0]{
        if err:=value.IndependentWriters.Validate();err!=nil{return err}
    }else if value.IndependentWriters!=(IndependentWriterSettings{}){
        return errors.New("unbound deployment config must not contain runtime SIDs")
    }
    l,err:=ficustody.NewIndependentWindowsLayout(value.CustodyRoot)
    if err!=nil{return err}
    server,err:=l.Producer(ficustody.ServerProducer)
    if err!=nil{return err}
    usn,err:=l.Producer(ficustody.USNProducer)
    if err!=nil{return err}
    for _,p:=range [][2]string{
        {value.StateDir,server.State},{value.SpoolDir,server.Spool},
        {value.USNCaptureDir,usn.Capture},{value.StageDir,l.Root()+`\sender\stage`},
    }{
        if !strings.EqualFold(p[0],p[1]){return fmt.Errorf("independent storage path %q must be %q",p[0],p[1])}
    }
    return nil
}

func validateWindowsPath(path string) error {
	if !utf8.ValidString(path) {
		return errors.New("path is not valid UTF-8")
	}
	if len(path) < 3 {
		return errors.New("path must be an absolute local Windows path")
	}
	if !isASCIILetter(path[0]) || path[1] != ':' || path[2] != '\\' {
		return errors.New("path must be an absolute local Windows path such as D:\\Shares\\Finance")
	}
	if strings.Contains(path, "/") {
		return errors.New("path must use Windows backslashes")
	}
	if strings.ContainsRune(path[3:], ':') {
		return errors.New("path contains an unexpected ':'")
	}
	for _, part := range strings.Split(path[3:], "\\") {
		switch part {
		case ".", "..":
			return errors.New("path must not contain '.' or '..' segments")
		}
	}
	return nil
}
