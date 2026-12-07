// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
    "time"
)

func TestDeploymentConfigFileProposalNormalizesExactInstallerContract(t *testing.T) {
	report := deploymentConfigTestReport()
	inputs := deploymentConfigTestInputs()

	manual, err := BuildManualDeploymentConfigProposal(report, inputs)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "fi.conf")
	if err := os.WriteFile(path, manual.Normalized, 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadDeploymentConfigProposal(report, path)
	if err != nil {
		t.Fatal(err)
	}

	if loaded.SourceMode != deploymentConfigSourceFile {
		t.Fatalf("source mode=%q", loaded.SourceMode)
	}
	if !strings.EqualFold(loaded.NormalizedSHA256, manual.NormalizedSHA256) {
		t.Fatalf("normalized hash=%s want=%s", loaded.NormalizedSHA256, manual.NormalizedSHA256)
	}
	if string(loaded.Normalized) != string(manual.Normalized) {
		t.Fatalf("normalized config differs:\n%s\nwant:\n%s", loaded.Normalized, manual.Normalized)
	}
	if loaded.Inputs.ReceiverAddress != inputs.ReceiverAddress ||
		loaded.Inputs.ReceiverName != inputs.ReceiverName ||
		loaded.Inputs.SpoolDir != inputs.SpoolDir ||
		loaded.Inputs.StageDir != inputs.StageDir ||
		loaded.Inputs.StateDir != inputs.StateDir {
		t.Fatalf("loaded inputs=%+v want=%+v", loaded.Inputs, inputs)
	}
}

func TestDeploymentConfigFilePreservesBaselineCPUQuota(t *testing.T) {
    report:=deploymentConfigTestReport()
    manual,err:=BuildManualDeploymentConfigProposal(report,deploymentConfigTestInputs())
    if err!=nil{t.Fatal(err)}
    raw:=strings.Replace(string(manual.Normalized),
        "baseline.max_cpu_percent = 50","baseline.max_cpu_percent = 65",1)
    if raw==string(manual.Normalized){t.Fatal("installer omitted baseline CPU field")}
    path:=filepath.Join(t.TempDir(),"fi.conf")
    if err:=os.WriteFile(path,[]byte(raw),0600);err!=nil{t.Fatal(err)}
    selected,err:=LoadDeploymentConfigProposal(report,path)
    if err!=nil{t.Fatal(err)}
    if selected.Inputs.BaselineMaxCPUPercent!=65 {
        t.Fatalf("installer lost configured baseline CPU: %+v",selected.Inputs)
    }
    if !strings.Contains(string(selected.Normalized),"baseline.max_cpu_percent = 65"){
        t.Fatalf("installer normalized wrong CPU setting: %s",selected.Normalized)
    }
}

func TestDeploymentConfigFileRejectsUnsupportedFixedValue(t *testing.T) {
	report := deploymentConfigTestReport()
	inputs := deploymentConfigTestInputs()

	manual, err := BuildManualDeploymentConfigProposal(report, inputs)
	if err != nil {
		t.Fatal(err)
	}

	mutated := strings.Replace(
		string(manual.Normalized),
		"sender.poll_interval = 5s",
		"sender.poll_interval = 6s",
		1,
	)
	path := filepath.Join(t.TempDir(), "fi.conf")
	if err := os.WriteFile(path, []byte(mutated), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = LoadDeploymentConfigProposal(report, path)
	if err == nil {
		t.Fatal("unsupported fixed config unexpectedly accepted")
	}
	if !strings.Contains(err.Error(), "approved FI 1.1 operational contract") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDeploymentConfigFileRejectsWrongSourceIdentity(t *testing.T) {
	report := deploymentConfigTestReport()
	inputs := deploymentConfigTestInputs()

	manual, err := BuildManualDeploymentConfigProposal(report, inputs)
	if err != nil {
		t.Fatal(err)
	}

	mutated := strings.Replace(
		string(manual.Normalized),
		"source.id = iss-fs-19.iss.local",
		"source.id = wrong-host.iss.local",
		1,
	)
	path := filepath.Join(t.TempDir(), "fi.conf")
	if err := os.WriteFile(path, []byte(mutated), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = LoadDeploymentConfigProposal(report, path)
	if err == nil {
		t.Fatal("wrong source identity unexpectedly accepted")
	}
}

func TestDeploymentConfigApprovalRequiresExactDigestToken(t *testing.T) {
	proposal, err := BuildManualDeploymentConfigProposal(
		deploymentConfigTestReport(),
		deploymentConfigTestInputs(),
	)
	if err != nil {
		t.Fatal(err)
	}

	token := "APPROVE-CONFIG " + strings.ToUpper(proposal.DigestSHA256[:16]) + "\n"
	var output strings.Builder
	approval, err := PromptDeploymentConfigApproval(
		strings.NewReader(token),
		&output,
		proposal,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !approval.Given || !strings.EqualFold(approval.DigestSHA256, proposal.DigestSHA256) {
		t.Fatalf("approval=%+v proposal=%+v", approval, proposal)
	}
	if !strings.Contains(output.String(), "BEGIN EXACT NORMALIZED FI CONFIGURATION TO INSTALL") {
		t.Fatalf("approval output missing exact config:\n%s", output.String())
	}
}

func TestDeploymentConfigApprovalRejectsWrongToken(t *testing.T) {
	proposal, err := BuildManualDeploymentConfigProposal(
		deploymentConfigTestReport(),
		deploymentConfigTestInputs(),
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = PromptDeploymentConfigApproval(
		strings.NewReader("APPROVE-CONFIG WRONG\n"),
		&strings.Builder{},
		proposal,
	)
	if err == nil {
		t.Fatal("wrong approval token unexpectedly accepted")
	}
}

func deploymentConfigTestInputs() PlanInputs {
	return PlanInputs{
		GovernedRoots:   []string{`C:\FI-Governed-Test`},
		ReceiverAddress: "192.168.1.219:8443",
		ReceiverName:    "fi-receiver-b.iss.local",
		SpoolDir:        `C:\ProgramData\FI\spool`,
		StageDir:        `C:\ProgramData\FI\transport-v2-drain\stage`,
		StateDir:        `C:\ProgramData\FI\state`,
	}
}

func deploymentConfigTestReport() Report {
	return Report{
		Config: ConfigState{
			Path:     `C:\ProgramData\FI\config\fi.conf`,
			Presence: presenceAbsent,
		},
		Host: HostState{
			Computer:  "ISS-FS-19",
			DomainDNS: "iss.local",
		},
	}
}

func TestFreshSourceModeFileApprovalRoundTripsEveryExactCustodySetting(t *testing.T){
    report:=deploymentConfigTestReport()
    inputs:=deploymentConfigTestInputs()
    inputs.USNMode="volume-source-v1"
    inputs.CustodyRoot=`C:\ProgramData\FI\custody`
    inputs.USNCaptureDir=`C:\ProgramData\FI\custody\volumes`
    inputs.SpoolDir=`C:\ProgramData\FI\custody\spool`
    inputs.StageDir=`C:\ProgramData\FI\custody\stage`
    inputs.StateDir=`C:\ProgramData\FI\custody\state`
    inputs.USNCaptureEvery=100*time.Millisecond
    inputs.USNProcessingEvery=250*time.Millisecond
    inputs.USNCaptureMaxBytes=64<<30
    inputs.USNCaptureMinFreeBytes=8<<30
    inputs.USNObservationEvery=2*time.Second
    inputs.USNObservationMaxObjectsPerSegment=2048
    // Contract roundtrip is independent of the live runner's disk topology.
    // Production entrypoints MUST enforce the real NTFS-volume isolation gate.
    contractOnly:=func(config.Config)error{return nil}
    proposal,err:=buildDeploymentConfigProposalWithIsolation(
        report,inputs,deploymentConfigSourceManual,"","",contractOnly)
    if err!=nil{t.Fatalf("fresh source config contract not valid: %v",err)}
    path:=filepath.Join(t.TempDir(),"fresh-fi.conf")
    if err:=os.WriteFile(path,proposal.Normalized,0600);err!=nil{t.Fatal(err)}
    loaded,err:=loadDeploymentConfigProposalWithIsolation(report,path,contractOnly)
    if err!=nil{t.Fatalf("installer rejected its own source normalization contract: %v",err)}
    if !strings.Contains(string(loaded.Normalized),"collector.usn_mode = volume-source-v1") ||
        !strings.Contains(string(loaded.Normalized),"collector.usn_capture_every = 100ms") ||
        !strings.Contains(string(loaded.Normalized),"storage.usn_capture_dir = C:\\ProgramData\\FI\\custody\\volumes") ||
        !strings.Contains(string(loaded.Normalized),"storage.custody_root = C:\\ProgramData\\FI\\custody") ||
        !strings.EqualFold(proposal.NormalizedSHA256,loaded.NormalizedSHA256){
        t.Fatalf("source authority or exact approved bytes did not survive installer: %s",loaded.Normalized)
    }
    if loaded.Inputs.CustodyRoot!=inputs.CustodyRoot ||
        loaded.Inputs.USNCaptureEvery!=100*time.Millisecond ||
        loaded.Inputs.USNProcessingEvery!=250*time.Millisecond ||
        loaded.Inputs.USNCaptureMaxBytes!=64<<30 ||
        loaded.Inputs.USNCaptureMinFreeBytes!=8<<30 ||
        loaded.Inputs.USNObservationEvery!=2*time.Second ||
        loaded.Inputs.USNObservationMaxObjectsPerSegment!=2048 {
        t.Fatalf("FI installer lost reviewed source capacity/interval authority: %+v",loaded.Inputs)
    }
    mutated:=strings.Replace(string(proposal.Normalized),
        "collector.usn_capture_every = 100ms",
        "collector.usn_capture_every = 10m",1)
    if err:=os.WriteFile(path,[]byte(mutated),0600);err!=nil{t.Fatal(err)}
    if _,err:=loadDeploymentConfigProposalWithIsolation(report,path,contractOnly);err==nil{
        t.Fatal("unsafe legacy source capture interval accepted in exact installer file")
    }
    // FI v1 intentionally captures the NTFS volume containing its protected
    // custody root. The real installer must accept the exact, single-root
    // configuration; separate native ACL/FILE_ID proof still controls whether
    // any FI-generated USN event may be excluded.
    if _,err:=BuildManualDeploymentConfigProposal(report,inputs);err!=nil{
        t.Fatalf("production installer rejected FI v1 protected C: custody layout: %v",err)
    }
}

func TestDeploymentConfigPreservesNondefaultBaselineWorkers(t *testing.T){
    report:=deploymentConfigTestReport()
    manual,err:=BuildManualDeploymentConfigProposal(report,deploymentConfigTestInputs())
    if err!=nil{t.Fatal(err)}
    original:=string(manual.Normalized)
    mutated:=strings.Replace(original,
        "baseline.workers = 8","baseline.workers = 12",1)
    if original==mutated{t.Fatal("installer omitted bounded baseline worker field")}
    path:=filepath.Join(t.TempDir(),"fi.conf")
    if err:=os.WriteFile(path,[]byte(mutated),0600);err!=nil{t.Fatal(err)}
    selected,err:=LoadDeploymentConfigProposal(report,path)
    if err!=nil{t.Fatal(err)}
    if selected.Inputs.BaselineWorkers!=12{
        t.Fatalf("installer dropped worker pool setting: %+v",selected.Inputs)
    }
    if !strings.Contains(string(selected.Normalized),"baseline.workers = 12"){
        t.Fatalf("installer changed worker count in signed config: %s",selected.Normalized)
    }
}


func TestDeploymentConfigPreservesIndependentBaselineWorkers(t *testing.T) {
    report := deploymentConfigTestReport()
    inputs := deploymentConfigTestInputs()
    inputs.BaselineWorkers = 8
    inputs.BaselineGovernedWorkers = 16
    inputs.BaselineServerWorkers = 4
    manual, err := BuildManualDeploymentConfigProposal(report, inputs)
    if err != nil { t.Fatal(err) }
    path := filepath.Join(t.TempDir(), "fi.conf")
    if err := os.WriteFile(path, manual.Normalized, 0600); err != nil { t.Fatal(err) }
    loaded, err := LoadDeploymentConfigProposal(report, path)
    if err != nil { t.Fatal(err) }
    if loaded.Inputs.BaselineGovernedWorkers != 16 || loaded.Inputs.BaselineServerWorkers != 4 ||
        loaded.Inputs.BaselineWorkers != 8 || loaded.NormalizedSHA256 != manual.NormalizedSHA256 {
        t.Fatalf("independent settings lost through approval: %+v", loaded.Inputs)
    }
    if !strings.Contains(string(loaded.Normalized), "baseline.governed_workers = 16") ||
        !strings.Contains(string(loaded.Normalized), "baseline.server_workers = 4") {
        t.Fatalf("missing independent overrides: %s", loaded.Normalized)
    }
    for _, bad := range []int{-1, 33} {
        invalid := inputs
        invalid.BaselineGovernedWorkers = bad
        if _, err := BuildManualDeploymentConfigProposal(report, invalid); err == nil {
            t.Fatalf("invalid governed workers %d accepted", bad)
        }
        invalid = inputs
        invalid.BaselineServerWorkers = bad
        if _, err := BuildManualDeploymentConfigProposal(report, invalid); err == nil {
            t.Fatalf("invalid server workers %d accepted", bad)
        }
    }
}


func TestFreshFourProducerProposalAndInstalledConfigRoundTrip(t *testing.T){
 report:=deploymentConfigTestReport()
 inputs:=deploymentConfigTestInputs()
 inputs.IndependentCustody=true
 inputs.BaselineMaxCPUPercent=100 // legacy baseline setting; actual adaptive jobs use per-role settings.
 inputs.USNMode="volume-source-v1"
 inputs.CustodyRoot=`C:\ProgramData\FI\custody`
 inputs.USNCaptureDir=inputs.CustodyRoot+`\usn\capture`
 inputs.SpoolDir=inputs.CustodyRoot+`\collector\spool`
 inputs.StateDir=inputs.CustodyRoot+`\collector\state`
 inputs.StageDir=inputs.CustodyRoot+`\sender\stage`
 inputs.USNCaptureEvery=250*time.Millisecond
 inputs.USNProcessingEvery=time.Second
 inputs.USNCaptureMaxBytes=64<<30
 inputs.USNCaptureMinFreeBytes=8<<30
 inputs.USNObservationEvery=2*time.Second
 inputs.USNObservationMaxObjectsPerSegment=2048
 d:=adaptivework.DefaultSettings()
 collector:=d;collector.MaxWorkers=8
 governed:=d;governed.MaxWorkers=12
 usn:=d;usn.MaxCPUPercent=40
 security:=d;security.MaxCPUPercent=55
 inputs.ProducerResources=config.ProducerResourceSettings{Collector:collector,Governed:governed,USN:usn,Security:security}
 contractOnly:=func(config.Config)error{return nil}
 proposal,err:=buildDeploymentConfigProposalWithIsolation(report,inputs,deploymentConfigSourceManual,"","",contractOnly)
 if err!=nil{t.Fatal(err)}
 path:=filepath.Join(t.TempDir(),"four-producer.conf")
 if err:=os.WriteFile(path,proposal.Normalized,0600);err!=nil{t.Fatal(err)}
 loaded,err:=loadDeploymentConfigProposalWithIsolation(report,path,contractOnly)
 if err!=nil{t.Fatal(err)}
 if loaded.Inputs.ProducerResources!=inputs.ProducerResources||loaded.NormalizedSHA256!=proposal.NormalizedSHA256{
  t.Fatal("adaptive settings changed across approval")
 }
 value,err:=config.ParseDeploymentProposal(strings.NewReader(string(loaded.Normalized)))
 if err!=nil{t.Fatal(err)}
 if value.Sender.GenerationInterval!=5*time.Minute{t.Fatal("sender interval regressed")}
 value.Storage.IndependentWriters=config.IndependentWriterSettings{
  Server:"S-1-5-21-111-222-333-1001",Governed:"S-1-5-21-111-222-333-1002",
  USN:"S-1-5-21-111-222-333-1003",Sender:"S-1-5-21-111-222-333-1004",Security:"S-1-5-21-111-222-333-1005",
 }
 raw,err:=renderApproval2OperationalConfig(value)
 if err!=nil{t.Fatal(err)}
 installed,err:=config.Parse(strings.NewReader(string(raw)))
 if err!=nil||!sameApproval2OperationalConfig(installed,value){t.Fatalf("installed resource contract: %v",err)}
 value.Storage.IndependentWriters.Security=""
 if _,err:=renderApproval2OperationalConfig(value);err==nil{t.Fatal("installed config without Security SID accepted")}
}

func TestBoundedFreshProposalPreservesApprovedStorageThroughActivation(t *testing.T){
 report:=deploymentConfigTestReport()
 inputs:=deploymentConfigTestInputs()
 inputs.IndependentCustody=true
 inputs.BaselineMaxCPUPercent=100
 inputs.USNMode="volume-source-v1"
 inputs.CustodyRoot=`C:\ProgramData\FI\custody`
 inputs.USNCaptureDir=inputs.CustodyRoot+`\usn\capture`
 inputs.SpoolDir=inputs.CustodyRoot+`\collector\spool`
 inputs.StateDir=inputs.CustodyRoot+`\collector\state`
 inputs.StageDir=inputs.CustodyRoot+`\sender\stage`
 inputs.USNCaptureEvery=250*time.Millisecond
 inputs.USNProcessingEvery=time.Second
 inputs.USNCaptureMaxBytes=64<<30
 inputs.USNCaptureMinFreeBytes=8<<30
 inputs.USNObservationEvery=2*time.Second
 inputs.USNObservationMaxObjectsPerSegment=2048
 d:=adaptivework.DefaultSettings()
 inputs.ProducerResources=config.ProducerResourceSettings{Collector:d,Governed:d,USN:d,Security:d}
 inputs.GovernedRoots=[]string{`G:\FI-Test`}
 inputs.BoundedStorage=config.BoundedStorageSettings{
  WorkingMultiplier:3,PoolPath:`G:\FI-Pool`,PoolMode:"time",PoolMaxSize:50<<30,PoolOutageWindow:24*time.Hour,DeliveryWorkers:4,
  Volumes:[]config.WorkingVolumeSettings{{Drive:"G",Root:`G:\FI-Work`,RolloverSize:500<<20,MinFree:8<<30},{Drive:"C",Root:inputs.CustodyRoot,RolloverSize:500<<20,MinFree:8<<30}},
 }
 inputs.BoundedStorage.ProducerCapacity.Collector.RolloverBytes=500<<20
 inputs.BoundedStorage.ProducerCapacity.Collector.WorkingMultiplier=3
 inputs.BoundedStorage.ProducerCapacity.Governed=inputs.BoundedStorage.ProducerCapacity.Collector
 inputs.BoundedStorage.ProducerCapacity.USN=inputs.BoundedStorage.ProducerCapacity.Collector
 inputs.BoundedStorage.ProducerCapacity.Security=inputs.BoundedStorage.ProducerCapacity.Collector
 inputs.OperationalTuning=ApprovedOperationalTuning{
  CollectionEvery:2*time.Minute,SupportingRefreshEvery:20*time.Minute,USNEvery:9*time.Minute,WindowsSecurityEvery:45*time.Second,ReceiverTimeout:40*time.Second,
  Sender:config.SenderSettings{GenerationInterval:4*time.Minute,GenerationMaxEncodedBytes:8<<30,GenerationTransferTimeout:time.Hour,PollInterval:3*time.Second,RetryBackoff:7*time.Second,RecoveryTimeout:time.Hour},
  Spool:config.SpoolSettings{MaxBatchRecords:12345,MaxRecordBytes:16<<20,TargetBatchBytes:64<<20},
 }
 inputs.ProducerResources.Publication=config.PublicationSettings{StreamingTargetBatchBytes:16<<20,BatchMaxAge:3*time.Minute,BaselineCheckpointEvery:45*time.Second,BaselineCheckpointEntries:2048,USNPublicationEvery:2*time.Minute,USNGroupMaxBytes:96<<20}
 contractOnly:=func(config.Config)error{return nil}
 proposal,err:=buildDeploymentConfigProposalWithIsolation(report,inputs,deploymentConfigSourceManual,"","",contractOnly)
 if err!=nil{t.Fatal(err)}
 if inputs.BoundedStorage.Volumes[0].Drive!="G"{t.Fatal("approval mutated caller inventory")}
 path:=filepath.Join(t.TempDir(),"bounded.conf")
 if err:=os.WriteFile(path,proposal.Normalized,0600);err!=nil{t.Fatal(err)}
 loaded,err:=loadDeploymentConfigProposalWithIsolation(report,path,contractOnly)
 if err!=nil{t.Fatal(err)}
 if !sameApprovedBoundedStorage(loaded.Inputs.BoundedStorage,cloneApprovedBoundedStorage(inputs.BoundedStorage))||loaded.NormalizedSHA256!=proposal.NormalizedSHA256{t.Fatal("bounded approval round trip changed")}
 if loaded.Inputs.OperationalTuning!=inputs.OperationalTuning||loaded.Inputs.ProducerResources.Publication!=inputs.ProducerResources.Publication{t.Fatal("file proposal lost nondefault operational values")}
 changedCapacity:=inputs
 changedCapacity.BoundedStorage.ProducerCapacity.Security.RolloverBytes=600<<20
 capacity,err:=buildDeploymentConfigProposalWithIsolation(report,changedCapacity,deploymentConfigSourceManual,"","",contractOnly)
 if err!=nil||capacity.DigestSHA256==proposal.DigestSHA256{t.Fatal("producer capacity not bound to approval",err)}
 changedAge:=inputs
 changedAge.ProducerResources.Publication.BatchMaxAge=4*time.Minute
 age,err:=buildDeploymentConfigProposalWithIsolation(report,changedAge,deploymentConfigSourceManual,"","",contractOnly)
 if err!=nil||age.DigestSHA256==proposal.DigestSHA256{t.Fatal("batch age not bound to approval",err)}
 changedTuning:=inputs
 changedTuning.OperationalTuning.Sender.GenerationInterval=3*time.Minute
 tuned,err:=buildDeploymentConfigProposalWithIsolation(report,changedTuning,deploymentConfigSourceManual,"","",contractOnly)
 if err!=nil||tuned.DigestSHA256==proposal.DigestSHA256{t.Fatal("operational tuning not bound to approval",err)}
 changed:=inputs
 changed.BoundedStorage=cloneApprovedBoundedStorage(inputs.BoundedStorage)
 changed.BoundedStorage.DeliveryWorkers=3
 different,err:=buildDeploymentConfigProposalWithIsolation(report,changed,deploymentConfigSourceManual,"","",contractOnly)
 if err!=nil||different.DigestSHA256==proposal.DigestSHA256{t.Fatal("delivery workers not bound to approval",err)}
 changed.BoundedStorage.Volumes[0].Root+="\nforeign=value"
 if _,err:=buildDeploymentConfigProposalWithIsolation(report,changed,deploymentConfigSourceManual,"","",contractOnly);err==nil{t.Fatal("invalid bounded path accepted")}
 value,err:=config.ParseDeploymentProposal(strings.NewReader(string(loaded.Normalized)))
 if err!=nil{t.Fatal(err)}
 value.Storage.IndependentWriters=config.IndependentWriterSettings{Server:"S-1-5-21-111-222-333-1001",Governed:"S-1-5-21-111-222-333-1002",USN:"S-1-5-21-111-222-333-1003",Sender:"S-1-5-21-111-222-333-1004",Security:"S-1-5-21-111-222-333-1005"}
 value.Storage.InstallRoot=`C:\Program Files\FI`
 value.Storage.DataRoot=`C:\ProgramData\FI`
 installed,err:=renderApproval2OperationalConfig(value)
 if err!=nil{t.Fatal("bounded installed config rendering",err)}
 parsed,err:=config.Parse(strings.NewReader(string(installed)))
 if err!=nil{t.Fatal(err)}
 if !sameApprovedBoundedStorage(parsed.BoundedStorage,cloneApprovedBoundedStorage(inputs.BoundedStorage))||parsed.Storage.IndependentWriters!=value.Storage.IndependentWriters||approvedOperationalTuning(parsed)!=inputs.OperationalTuning||parsed.ProducerResources.Publication!=inputs.ProducerResources.Publication{t.Fatal("installed configuration lost approved settings")}
 if parsed.Storage.InstallRoot!=value.Storage.InstallRoot||parsed.Storage.DataRoot!=value.Storage.DataRoot{t.Fatal("installed FI namespace roots lost")}
 value.Storage.IndependentWriters.Security=""
 if _,err:=renderApproval2OperationalConfig(value);err==nil{t.Fatal("bounded runtime accepted missing Security identity")}
}
