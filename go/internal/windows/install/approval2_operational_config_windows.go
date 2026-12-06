// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/privilegedaudit"
)

func approval2OperationalConfigProposal(
	report Report,
	plan InstallPlan,
	inputs PlanInputs,
) (ConfigState, error) {
	working := report
	var proposalPlan InstallPlan

	planConfiguration(
		&proposalPlan,
		&working,
		inputs,
	)

	if proposalPlan.HasBlockers() {
		return ConfigState{}, errors.New(
			"Approval 2 operational configuration proposal contains blockers",
		)
	}

	if proposalPlan.HasQuestions() {
		return ConfigState{}, errors.New(
			"Approval 2 operational configuration proposal still contains unanswered questions",
		)
	}

	proposal := working.Config

	if proposal.Presence != presenceAbsent {
		return ConfigState{}, fmt.Errorf(
			"Approval 2 operational configuration proposal requires presence=%s; observed=%s",
			presenceAbsent,
			proposal.Presence,
		)
	}

	if err := validateProposedConfigPaths(
		proposal,
	); err != nil {
		return ConfigState{}, fmt.Errorf(
			"validate Approval 2 operational configuration proposal: %w",
			err,
		)
	}

	if err := validateApproval2OperationalConfigPlan(
		plan,
		proposal,
	); err != nil {
		return ConfigState{}, err
	}

	return proposal, nil
}

func approval2OperationalConfigRequired(
	report Report,
	plan InstallPlan,
) bool {
	configPath := strings.TrimSpace(
		report.Config.Path,
	)
	expectedSource := approval2ExpectedSourceTarget(
		report,
	)

	for _, action := range plan.Actions {
		if action.Authority != "CONFIG" ||
			!planActionMutates(
				action.Action,
			) {
			continue
		}

		target := strings.TrimSpace(
			action.Target,
		)

		if configPath != "" &&
			strings.EqualFold(
				target,
				configPath,
			) {
			return true
		}

		if expectedSource != "" &&
			strings.EqualFold(
				target,
				expectedSource,
			) {
			return true
		}
	}

	return false
}

func approval2ExpectedSourceTarget(
	report Report,
) string {
	computer := strings.TrimSpace(
		report.Host.Computer,
	)
	domain := strings.TrimSpace(
		report.Host.DomainDNS,
	)

	if computer == "" ||
		domain == "" ||
		strings.EqualFold(
			computer,
			notKnown,
		) ||
		strings.EqualFold(
			domain,
			notKnown,
		) {
		return ""
	}

	return "source.id=" + strings.ToLower(
		computer+"."+domain,
	)
}

func approval2OperationalConfigValue(
	proposal ConfigState,
) (config.Config, error) {
	for name, value := range map[string]string{
		"configuration path": proposal.Path,
		"receiver address":   proposal.ReceiverAddress,
		"receiver name":      proposal.ReceiverName,
		"source id":          proposal.SourceID,
		"spool directory":    proposal.SpoolDir,
		"stage directory":    proposal.StageDir,
		"state directory":    proposal.StateDir,
	} {
		if strings.TrimSpace(value) == "" {
			return config.Config{}, fmt.Errorf(
				"Approval 2 operational configuration %s is empty",
				name,
			)
		}
		if strings.ContainsAny(value, "\r\n") {
			return config.Config{}, fmt.Errorf(
				"Approval 2 operational configuration %s contains a line break",
				name,
			)
		}
	}

	if len(proposal.GovernedRoots) == 0 {
		return config.Config{}, errors.New(
			"Approval 2 operational configuration requires at least one governed root",
		)
	}

	for _, root := range proposal.GovernedRoots {
		if strings.ContainsAny(root, "\r\n") {
			return config.Config{}, fmt.Errorf(
				"Approval 2 governed root %q contains a line break",
				root,
			)
		}
	}

	value := config.Config{
		VersionID: config.Version11,
        ProducerResources:proposal.ProducerResources,
        BoundedStorage:cloneApprovedBoundedStorage(proposal.BoundedStorage),
        CRLAPI:proposal.CRLAPI,
        Baseline: config.BaselineSettings{
            MaxCPUPercent:proposal.BaselineMaxCPUPercent,
            Workers:proposal.BaselineWorkers,
            GovernedWorkers:proposal.BaselineGovernedWorkers,
            ServerWorkers:proposal.BaselineServerWorkers,
        },
		GovernedRoots: append(
			[]string(nil),
			proposal.GovernedRoots...,
		),
		Collector: config.CollectorSettings{
			CollectionEvery:        time.Minute,
			SupportingRefreshEvery: 30 * time.Minute,
			USNEvery:               10 * time.Minute,
			WindowsSecurityEvery:   time.Minute,
		},
		Receiver: config.ReceiverSettings{
			Address: proposal.ReceiverAddress,
			Name:    proposal.ReceiverName,
			Timeout: 30 * time.Second,
		},
		Sender: config.SenderSettings{
			GenerationInterval:        10 * time.Minute,
			GenerationMaxEncodedBytes: 17179869184,
			GenerationTransferTimeout: 2 * time.Hour,
			PollInterval:              5 * time.Second,
			RecoveryThresholdBytes:    0,
			RecoveryTimeout:           2 * time.Hour,
			RetryBackoff:              5 * time.Second,
		},
		Source: config.SourceSettings{
			ID: proposal.SourceID,
		},
		Spool: config.SpoolSettings{
			MaxBatchRecords:  262144,
			MaxRecordBytes:   67108864,
			TargetBatchBytes: 134217728,
		},
		Storage: config.StorageSettings{
			SpoolDir: proposal.SpoolDir,
			StageDir: proposal.StageDir,
			StateDir: proposal.StateDir,
            CustodyRoot:proposal.CustodyRoot,
            RetainedInventory:proposal.RetainedInventory,
            Layout:proposal.StorageLayout,
		},
		Troubleshoot: config.TroubleshootSettings{},
	}
    if proposal.StorageLayout==config.IndependentStorageLayout{
        value.Sender.GenerationInterval=5*time.Minute
        value.Spool.MaxBatchRecords=spool.IndependentBatchRecords
    }
    if proposal.USNMode!=""{
        if proposal.USNMode!="volume-source-v1"{
            return config.Config{},fmt.Errorf("unapproved FI USN source mode %q",proposal.USNMode)
        }
        if strings.TrimSpace(proposal.USNCaptureDir)=="" ||
            proposal.USNCaptureEvery<=0 || proposal.USNProcessingEvery<=0 ||
            proposal.USNCaptureMaxBytes==0 || proposal.USNCaptureMinFreeBytes==0 ||
            proposal.USNObservationEvery<=0 ||
            proposal.USNObservationMaxObjectsPerSegment<=0 {
            return config.Config{},errors.New("FI source-volume fresh install requires explicit custody, capacity, free-space and independent schedules")
        }
        value.Collector.USNMode=proposal.USNMode
        value.Collector.USNCaptureEvery=proposal.USNCaptureEvery
        value.Collector.USNProcessingEvery=proposal.USNProcessingEvery
        value.Collector.USNCaptureMaxBytes=proposal.USNCaptureMaxBytes
        value.Collector.USNCaptureMinFreeBytes=proposal.USNCaptureMinFreeBytes
        value.Collector.USNObservationEvery=proposal.USNObservationEvery
        value.Collector.USNObservationMaxObjectsPerSegment=proposal.USNObservationMaxObjectsPerSegment
        value.Storage.USNCaptureDir=proposal.USNCaptureDir
    }else if proposal.CustodyRoot!="" || proposal.USNCaptureDir!="" || proposal.USNCaptureEvery!=0 ||
        proposal.USNProcessingEvery!=0 || proposal.USNCaptureMaxBytes!=0 ||
        proposal.USNCaptureMinFreeBytes!=0 ||
        proposal.USNObservationEvery!=0 ||
        proposal.USNObservationMaxObjectsPerSegment!=0 {
        return config.Config{},errors.New("FI source mode values cannot activate without explicit versioned opt-in")
    }

    if value.Baseline.MaxCPUPercent==0{
        value.Baseline.MaxCPUPercent=config.DefaultBaselineCPUMaxPercent
    }
    if value.Baseline.MaxCPUPercent<1||value.Baseline.MaxCPUPercent>100{
        return config.Config{},fmt.Errorf("baseline.max_cpu_percent must be 1-100, got %d",value.Baseline.MaxCPUPercent)
    }
    if value.Baseline.Workers==0{
        value.Baseline.Workers=config.DefaultBaselineWorkers
    }
    if value.Baseline.Workers<1||value.Baseline.Workers>config.MaxBaselineWorkers{
        return config.Config{},fmt.Errorf("baseline.workers must be 1-%d, got %d",
            config.MaxBaselineWorkers,value.Baseline.Workers)
    }

    if value.Baseline.GovernedWorkers==0{value.Baseline.GovernedWorkers=value.Baseline.Workers}
    if value.Baseline.ServerWorkers==0{value.Baseline.ServerWorkers=value.Baseline.Workers}
    if value.Baseline.GovernedWorkers<1||value.Baseline.GovernedWorkers>config.MaxBaselineWorkers{
        return config.Config{},fmt.Errorf("baseline.governed_workers must be 1-%d, got %d",config.MaxBaselineWorkers,value.Baseline.GovernedWorkers)
    }
    if value.Baseline.ServerWorkers<1||value.Baseline.ServerWorkers>config.MaxBaselineWorkers{
        return config.Config{},fmt.Errorf("baseline.server_workers must be 1-%d, got %d",config.MaxBaselineWorkers,value.Baseline.ServerWorkers)
    }

    if err:=applyApprovedOperationalTuning(&value,proposal.OperationalTuning);err!=nil{return config.Config{},err}
    if err:=config.ResolvePublicationSettings(&value);err!=nil{return config.Config{},err}
    // Fresh installation always begins with NO verified inventory completion.
    // Service mode will not infer it from the existence of USN anchors.
    for _,root:=range value.GovernedRoots{
        value.RootBaselines=append(value.RootBaselines,
            config.GovernedRootBaseline{Root:root,Baseline:false,BaselineDate:"never",BaselineCompletion:"never"})
    }
	if _, err := renderDeploymentOperationalConfig(value); err != nil {
		return config.Config{}, err
	}

	return value, nil
}

func joinApproval2RollbackFailure(
	base error,
	context string,
	rollback func() error,
) error {
	if base == nil {
		base = errors.New(
			"Approval 2 mutation failed",
		)
	}

	if rollback == nil {
		return base
	}

	rollbackErr := rollback()
	if rollbackErr == nil {
		return base
	}

	context = strings.TrimSpace(
		context,
	)
	if context == "" {
		context = "Approval 2 rollback"
	}

	return errors.Join(
		base,
		fmt.Errorf(
			"%s: %w",
			context,
			rollbackErr,
		),
	)
}
func createApproval2OperationalConfig(
	report Report,
	plan InstallPlan,
	inputs PlanInputs,
	handoff approval1PKIHandoff,
	transactionID string,
) (func() error, error) {
	if !validApproval2TransactionID(
		transactionID,
	) {
		return nil, fmt.Errorf(
			"invalid Approval 2 transaction ID %q",
			transactionID,
		)
	}

	proposal, err := approval2OperationalConfigProposal(
		report,
		plan,
		inputs,
	)
	if err != nil {
		return nil, err
	}

	expectedPath, err := config.DefaultPath()
	if err != nil {
		return nil, fmt.Errorf(
			"resolve fixed FI operational configuration path: %w",
			err,
		)
	}

	if !strings.EqualFold(
		filepath.Clean(
			strings.TrimSpace(
				proposal.Path,
			),
		),
		filepath.Clean(
			expectedPath,
		),
	) {
		return nil, fmt.Errorf(
			"operational configuration path=%q does not match fixed FI path=%q",
			proposal.Path,
			expectedPath,
		)
	}

	if report.Config.Presence != presenceAbsent {
		return nil, fmt.Errorf(
			"Approval 2 operational CONFIG CREATE requires presence=%s; observed=%s",
			presenceAbsent,
			report.Config.Presence,
		)
	}

	value, err := approval2OperationalConfigValue(
		proposal,
	)
	if err != nil {
		return nil, err
	}

    var independent IndependentFIIdentities
    if value.Storage.Layout==config.IndependentStorageLayout{
        if !plan.Identities.Independent{return nil,errors.New("FI independent config lacks approved role accounts")}
        i:=plan.Identities
        independent,err=BindIndependentFIIdentitySIDs(IndependentFIIdentities{
            Server:i.CollectorSender,Governed:i.Governed,Source:i.Source,Sender:i.Sender,Security:i.Security,GovernedObservation:i.GovernedObservation,
            USNReader:i.USNReader,ObjReader:i.ObjReader,CRLRefresher:i.CRLRefresher,
        },func(id DesiredFIIdentity)(string,error){
            sid,err:=authoritativeDesiredFIIdentitySID(id)
            if err!=nil{return "",err}
            return sid.String(),nil
        })
        if err!=nil{return nil,err}
        value.Storage.IndependentWriters=config.IndependentWriterSettings{
            Server:independent.Server.SID,Governed:independent.Governed.SID,
            USN:independent.Source.SID,Sender:independent.Sender.SID,Security:independent.Security.SID,GovernedObservation:independent.GovernedObservation.SID,
        }
    }
    if value.Storage.Layout==config.IndependentStorageLayout{
        // These are the same fixed roots used by package installation and
        // operational config placement, not a caller-controlled ignore list.
        value.Storage.InstallRoot=`C:\Program Files\FI`
        value.Storage.DataRoot=filepath.Dir(filepath.Dir(expectedPath))
    }
	encoded, err := renderApproval2OperationalConfig(
		value,
	)
	if err != nil {
		return nil, err
	}

	directories, err :=
		approval2OperationalDirectoryPaths(
			proposal,
			handoff,
		)
	if err != nil {
		return nil, err
	}

	createdDirectories, err := prepareApproval2OwnedDirectories(
		directories,
	)
	if err != nil {
		return nil, err
	}

    var rollbackCustody func()error
    if value.BoundedStorage.Configured(){
        auditPath,err:=privilegedaudit.DirectoryForDataRoot(value.Storage.DataRoot)
        if err!=nil{return nil,errors.Join(err,rollbackApproval2CreatedDirectories(createdDirectories))}
        restoreAudit,err:=sealFreshApprovedAuditDirectory(auditPath,independent.USNReader.SID,createdDirectories)
        if err!=nil{return nil,errors.Join(err,rollbackApproval2CreatedDirectories(createdDirectories))}
        rollback,err:=provisionApprovedBoundedCustody(report,value,independent)
        if err!=nil{return nil,errors.Join(err,restoreAudit(),rollbackApproval2CreatedDirectories(createdDirectories))}
        rollbackCustody=func()error{return errors.Join(rollback(),restoreAudit())}
    }else if value.Storage.Layout==config.IndependentStorageLayout{
        layout,err:=value.IndependentProducerLayout()
        if err!=nil{return nil,errors.Join(err,rollbackApproval2CreatedDirectories(createdDirectories))}
        var source []string
        if layout.FourProducers(){source=[]string{value.Source.ID}}
        _,rollback,err:=provisionIndependentFreshCustody(layout,independent,source...)
        if err!=nil{return nil,errors.Join(err,rollbackApproval2CreatedDirectories(createdDirectories))}
        rollbackCustody=rollback
    }
	rollbackDirectories := func() error {
        var custodyErr error
        if rollbackCustody!=nil{custodyErr=rollbackCustody()}
		return errors.Join(custodyErr,rollbackApproval2CreatedDirectories(
			createdDirectories,
		))
	}

	configPath := filepath.Clean(
		proposal.Path,
	)

	if _, err := os.Lstat(
		configPath,
	); err == nil {
		base := fmt.Errorf(
			"Approval 2 CREATE refuses existing operational configuration %s",
			configPath,
		)

		return nil, joinApproval2RollbackFailure(
			base,
			"rollback Approval 2 operational directories",
			rollbackDirectories,
		)
	} else if !errors.Is(
		err,
		os.ErrNotExist,
	) {
		base := fmt.Errorf(
			"inspect Approval 2 operational configuration destination %s: %w",
			configPath,
			err,
		)

		return nil, joinApproval2RollbackFailure(
			base,
			"rollback Approval 2 operational directories",
			rollbackDirectories,
		)
	}

	stage := configPath +
		".fi-new-" +
		transactionID

	removeStage := func() error {
		err := removeFileWithRetry(
			stage,
			5*time.Second,
		)
		if err == nil ||
			errors.Is(
				err,
				os.ErrNotExist,
			) {
			return nil
		}

		return fmt.Errorf(
			"remove staged FI operational configuration %s: %w",
			stage,
			err,
		)
	}

	rollbackStageAndDirectories := func() error {
		return errors.Join(
			removeStage(),
			rollbackDirectories(),
		)
	}

	if err := removeStage(); err != nil {
		return nil, joinApproval2RollbackFailure(
			err,
			"rollback Approval 2 operational directories",
			rollbackDirectories,
		)
	}

	if err := writeApproval2ExclusiveFile(
		stage,
		encoded,
	); err != nil {
		return nil, joinApproval2RollbackFailure(
			err,
			"rollback Approval 2 operational directories",
			rollbackDirectories,
		)
	}

	staged, err := config.Load(
		stage,
	)
	if err != nil {
		base := fmt.Errorf(
			"verify staged FI operational configuration: %w",
			err,
		)

		return nil, joinApproval2RollbackFailure(
			base,
			"rollback staged FI operational configuration",
			rollbackStageAndDirectories,
		)
	}

	if !sameApproval2OperationalConfig(
		staged,
		value,
	) {
		return nil, joinApproval2RollbackFailure(
			errors.New(
				"staged FI operational configuration does not match the approved typed contract",
			),
			"rollback staged FI operational configuration",
			rollbackStageAndDirectories,
		)
	}

	if err := os.Rename(
		stage,
		configPath,
	); err != nil {
		base := fmt.Errorf(
			"activate FI operational configuration %s: %w",
			configPath,
			err,
		)

		return nil, joinApproval2RollbackFailure(
			base,
			"rollback staged FI operational configuration",
			rollbackStageAndDirectories,
		)
	}

	rollback := func() error {
		var found []error

		if err := removeFileWithRetry(
			configPath,
			5*time.Second,
		); err != nil &&
			!errors.Is(
				err,
				os.ErrNotExist,
			) {
			found = append(
				found,
				err,
			)
		}

		if err := rollbackDirectories(); err != nil {
			found = append(
				found,
				err,
			)
		}

		return errors.Join(
			found...,
		)
	}

	activated, err := config.Load(
		configPath,
	)
	if err != nil {
		base := fmt.Errorf(
			"verify activated FI operational configuration: %w",
			err,
		)

		return nil, joinApproval2RollbackFailure(
			base,
			"rollback activated FI operational configuration",
			rollback,
		)
	}

	if !sameApproval2OperationalConfig(
		activated,
		value,
	) {
		return nil, joinApproval2RollbackFailure(
			errors.New(
				"activated FI operational configuration does not match the approved typed contract",
			),
			"rollback activated FI operational configuration",
			rollback,
		)
	}

	return rollback, nil
}
func prepareApproval2OwnedDirectories(
	paths []string,
) ([]string, error) {
	created := make(
		[]string,
		0,
	)
	seen := make(
		map[string]struct{},
	)

	rollback := func() error {
		return rollbackApproval2CreatedDirectories(
			created,
		)
	}

	for _, raw := range paths {
		path := filepath.Clean(
			strings.TrimSpace(
				raw,
			),
		)

		if path == "" ||
			path == "." {
			return nil, joinApproval2RollbackFailure(
				errors.New(
					"Approval 2 FI-owned directory path is empty",
				),
				"rollback previously created Approval 2 directories",
				rollback,
			)
		}

		key := strings.ToLower(
			path,
		)
		if _, found := seen[key]; found {
			continue
		}
		seen[key] = struct{}{}

		added, err := prepareApproval2OwnedDirectory(
			path,
		)
		if err != nil {
			return nil, joinApproval2RollbackFailure(
				err,
				"rollback previously created Approval 2 directories",
				rollback,
			)
		}

		for _, directory := range added {
			createdKey := strings.ToLower(
				directory,
			)
			if _, found := seen[createdKey]; !found {
				seen[createdKey] = struct{}{}
			}
			created = append(
				created,
				directory,
			)
		}
	}

	return created, nil
}
func prepareApproval2OwnedDirectory(
	path string,
) ([]string, error) {
	path = filepath.Clean(
		path,
	)

	missing := make(
		[]string,
		0,
	)
	cursor := path

	for {
		_, err := os.Lstat(
			cursor,
		)
		if err == nil {
			if err := requireApproval2PlainDirectory(
				cursor,
			); err != nil {
				return nil, err
			}
			break
		}

		if !errors.Is(
			err,
			os.ErrNotExist,
		) {
			return nil, fmt.Errorf(
				"inspect Approval 2 FI-owned directory %s: %w",
				cursor,
				err,
			)
		}

		missing = append(
			missing,
			cursor,
		)

		parent := filepath.Dir(
			cursor,
		)
		if parent == cursor ||
			parent == "." ||
			parent == "" {
			return nil, fmt.Errorf(
				"cannot establish existing parent for Approval 2 directory %s",
				path,
			)
		}
		cursor = parent
	}

	created := make(
		[]string,
		0,
		len(missing),
	)

	rollback := func() error {
		return rollbackApproval2CreatedDirectories(
			created,
		)
	}

	for index := len(missing) - 1; index >= 0; index-- {
		directory := missing[index]

		if err := os.Mkdir(
			directory,
			0o700,
		); err != nil {
			base := fmt.Errorf(
				"create Approval 2 FI-owned directory %s: %w",
				directory,
				err,
			)

			return nil, joinApproval2RollbackFailure(
				base,
				"rollback Approval 2 directory preparation",
				rollback,
			)
		}

		created = append(
			created,
			directory,
		)

		if err := withEnabledProcessPrivilege(
			"SeRestorePrivilege",
			func() error {
				return setNamedSecurityDescriptorFromSDDL(
					directory,
					desiredProtectedDirectorySDDL(
						nil,
					),
				)
			},
		); err != nil {
			base := fmt.Errorf(
				"protect Approval 2 FI-owned directory %s: %w",
				directory,
				err,
			)

			return nil, joinApproval2RollbackFailure(
				base,
				"rollback Approval 2 directory preparation",
				rollback,
			)
		}
	}

	return created, nil
}
// rollbackApproval2CreatedDirectories may retire only EMPTY directories
// created by this Approval 2 transaction. After SCM activation, those paths
// can contain native USN cursors, source anchors, baseline records, or sender
// custody written by FI service accounts. A recursive delete partially erases
// original-source evidence and can still fail on protected descendants. Never
// follow a reparse point or attempt selective child deletion here.
func rollbackApproval2CreatedDirectories(created []string) error {
	var found []error
	for index:=len(created)-1;index>=0;index-- {
		directory:=created[index]
		if err:=requireApproval2PlainDirectory(directory);err!=nil {
			if errors.Is(err,os.ErrNotExist){continue}
			found=append(found,fmt.Errorf(
				"FI transaction-owned directory retained for evidence (unsafe to remove): %s: %w",
				directory,err))
			continue
		}
		// Windows' nonrecursive Remove rejects a nonempty directory, so
		// source files are never enumerated, modified, or deleted.
		if err:=os.Remove(directory);err!=nil &&
			!errors.Is(err,os.ErrNotExist) {
			found=append(found,fmt.Errorf(
				"FI transaction-owned directory retained with possible native custody evidence: %s: %w",
				directory,err))
		}
	}
	return errors.Join(found...)
}

func renderApproval2OperationalConfig(value config.Config)([]byte,error){
 return renderOperationalConfig(value,false)
}
func renderDeploymentOperationalConfig(value config.Config)([]byte,error){
 return renderOperationalConfig(value,true)
}
func renderOperationalConfig(value config.Config,deployment bool)([]byte,error){
    if err:=config.ResolvePublicationSettings(&value);err!=nil{return nil,err}
	var builder strings.Builder

	fmt.Fprintf(&builder, "version_id: %s\n\n", value.VersionID)
	for index, root := range value.GovernedRoots {
		fmt.Fprintf(&builder, "governed_root: %s\n", root)
        if value.VersionID==config.Version11{
            if len(value.RootBaselines)!=len(value.GovernedRoots) ||
                value.RootBaselines[index].Root!=root{
                return nil,fmt.Errorf("FI root baseline status missing or misordered for %q",root)
            }
            meta:=value.RootBaselines[index]
            date:=meta.BaselineDate
            if date==""{date="never"}
            completion:=meta.BaselineCompletion
            if completion==""{completion="never"}
            fmt.Fprintf(&builder,"  baseline: %t\n  baselineDate: %s\n  baselineCompletion: %s\n",
                meta.Baseline,date,completion)
        }
	}

	fmt.Fprintf(&builder, "\nbaseline.max_cpu_percent = %d\nbaseline.workers = %d\n",
        value.Baseline.MaxCPUPercent,value.Baseline.Workers)
    // Omit equal overrides so editing the common default retains its meaning.
    if value.Baseline.GovernedWorkers!=value.Baseline.Workers{
        fmt.Fprintf(&builder,"baseline.governed_workers = %d\n",value.Baseline.GovernedWorkers)
    }
    if value.Baseline.ServerWorkers!=value.Baseline.Workers{
        fmt.Fprintf(&builder,"baseline.server_workers = %d\n",value.Baseline.ServerWorkers)
    }
	fmt.Fprintf(
		&builder,
		"\ncollector.collection_every = %s\ncollector.supporting_refresh_every = %s\ncollector.usn_every = %s\ncollector.windows_security_every = %s\n",
		value.Collector.CollectionEvery,
		value.Collector.SupportingRefreshEvery,
		value.Collector.USNEvery,
		value.Collector.WindowsSecurityEvery,
	)
    if value.Collector.USNMode=="volume-source-v1"{
        fmt.Fprintf(&builder,
            "collector.usn_mode = %s\ncollector.usn_capture_every = %s\ncollector.usn_processing_every = %s\ncollector.usn_capture_max_bytes = %s\ncollector.usn_capture_min_free_bytes = %s\ncollector.usn_observation_every = %s\ncollector.usn_observation_max_objects_per_segment = %d\n",
            value.Collector.USNMode,value.Collector.USNCaptureEvery,
            value.Collector.USNProcessingEvery,config.FormatStorageSize(value.Collector.USNCaptureMaxBytes),
            config.FormatStorageSize(value.Collector.USNCaptureMinFreeBytes),
            value.Collector.USNObservationEvery,
            value.Collector.USNObservationMaxObjectsPerSegment)
    }
	fmt.Fprintf(
		&builder,
		"\nspool.target_batch_bytes = %s\nspool.max_record_bytes = %s\nspool.max_batch_records = %d\n",
		config.FormatStorageSize(uint64(value.Spool.TargetBatchBytes)),
		config.FormatStorageSize(uint64(value.Spool.MaxRecordBytes)),
		value.Spool.MaxBatchRecords,
	)
	fmt.Fprintf(
		&builder,
		"\nstorage.spool_dir = %s\nstorage.stage_dir = %s\nstorage.state_dir = %s\n",
		value.Storage.SpoolDir,
		value.Storage.StageDir,
		value.Storage.StateDir,
	)
    if value.Storage.Layout==config.IndependentStorageLayout{
        fmt.Fprintf(&builder,"storage.layout = %s\n",value.Storage.Layout)
        if value.Storage.RetainedInventory!=""{fmt.Fprintf(&builder,"storage.retained_roots = %s\n",value.Storage.RetainedInventory)}
        if !deployment{
            if value.Storage.InstallRoot!=""||value.Storage.DataRoot!=""{
                fmt.Fprintf(&builder,"storage.install_root = %s\nstorage.data_root = %s\n",value.Storage.InstallRoot,value.Storage.DataRoot)
            }
            w:=value.Storage.IndependentWriters
            fmt.Fprintf(&builder,"storage.server_writer_sid = %s\nstorage.governed_writer_sid = %s\nstorage.usn_writer_sid = %s\nstorage.sender_writer_sid = %s\n",w.Server,w.Governed,w.USN,w.Sender)
        }
    }
    if err:=value.ProducerResources.ServiceCPU.Validate();err!=nil{return nil,err}
    for _,entry:=range value.ProducerResources.ServiceCPU.Entries(){
        if entry.Percent!=0{fmt.Fprintf(&builder,"%s.max_cpu_percent = %d\n",entry.Prefix,entry.Percent)}
    }
    if value.ProducerResources.Configured(){
        p:=value.ProducerResources
        if value.BoundedStorage.Configured(){
            r:=p.Retirement
            fmt.Fprintf(&builder,"storage_authority.retirement.idle_poll_interval = %s\nstorage_authority.retirement.max_groups_per_turn = %d\nstorage_authority.retirement.max_bytes_per_turn = %s\nstorage_authority.retirement.max_time_per_turn = %s\n",r.IdlePollInterval,r.MaxGroupsPerTurn,config.FormatStorageSize(r.MaxBytesPerTurn),r.MaxTimePerTurn)
            t:=p.Publication
            fmt.Fprintf(&builder,"spool.streaming_target_batch_bytes = %s\nspool.batch_max_age = %s\nbaseline.checkpoint_every = %s\nbaseline.checkpoint_entries = %d\nusn.publication_every = %s\nusn.publication_group_max_bytes = %s\n",config.FormatStorageSize(uint64(t.StreamingTargetBatchBytes)),t.BatchMaxAge,t.BaselineCheckpointEvery,t.BaselineCheckpointEntries,t.USNPublicationEvery,config.FormatStorageSize(uint64(t.USNGroupMaxBytes)))
        }
        for _,item:=range []struct{prefix string;min,max,cpu int}{
            {"collector",p.Collector.MinWorkers,p.Collector.MaxWorkers,p.Collector.MaxCPUPercent},
            {"governed",p.Governed.MinWorkers,p.Governed.MaxWorkers,p.Governed.MaxCPUPercent},
            {"usn",p.USN.MinWorkers,p.USN.MaxWorkers,p.USN.MaxCPUPercent},
            {"security",p.Security.MinWorkers,p.Security.MaxWorkers,p.Security.MaxCPUPercent},
        }{
            fmt.Fprintf(&builder,"%s.workers_min = %d\n%s.workers_max = %d\n%s.max_cpu_percent = %d\n",item.prefix,item.min,item.prefix,item.max,item.prefix,item.cpu)
        }
        if !deployment{fmt.Fprintf(&builder,"storage.security_writer_sid = %s\n",value.Storage.IndependentWriters.Security)}
        if p.FiveProducerConfigured(){
            if err:=renderApprovedObservationResources(&builder,p);err!=nil{return nil,err}
            if !deployment{
                if err:=value.Storage.IndependentWriters.ValidateFiveProducers();err!=nil{return nil,err}
                fmt.Fprintf(&builder,"storage.governed_observation_writer_sid = %s\n",value.Storage.IndependentWriters.GovernedObservation)
            }
        }
    }
    if value.Storage.CustodyRoot!=""{
        fmt.Fprintf(&builder,"storage.custody_root = %s\n",value.Storage.CustodyRoot)
    }
    if value.Collector.USNMode=="volume-source-v1"{
        fmt.Fprintf(&builder,"storage.usn_capture_dir = %s\n",value.Storage.USNCaptureDir)
    }
	fmt.Fprintf(&builder, "\nsource.id = %s\n", value.Source.ID)
	fmt.Fprintf(
		&builder,
		"\nsender.poll_interval = %s\nsender.retry_backoff = %s\nsender.generation_interval = %s\nsender.generation_max_encoded_bytes = %s\nsender.generation_transfer_timeout = %s\nsender.recovery_threshold_bytes = %s\nsender.recovery_timeout = %s\n",
		value.Sender.PollInterval,
		value.Sender.RetryBackoff,
		value.Sender.GenerationInterval,
		config.FormatStorageSize(value.Sender.GenerationMaxEncodedBytes),
		value.Sender.GenerationTransferTimeout,
		config.FormatStorageSize(value.Sender.RecoveryThresholdBytes),
		value.Sender.RecoveryTimeout,
	)
	fmt.Fprintf(
		&builder,
		"\nreceiver.address = %s\nreceiver.name = %s\nreceiver.timeout = %s\n",
		value.Receiver.Address,
		value.Receiver.Name,
		value.Receiver.Timeout,
	)
    if value.BoundedStorage.Configured(){
        if err:=renderApprovedBoundedStorage(&builder,value.BoundedStorage);err!=nil{return nil,err}
    }
	if value.CRLAPI.Configured(){
		fmt.Fprintf(&builder,"\ncrl.api_bind = %s\ncrl.api_backend_address = %s\ncrl.api_server_cert_sha256 = %s\n",value.CRLAPI.Bind,value.CRLAPI.BackendAddress,value.CRLAPI.ServerCertificateSHA256)
	}
	fmt.Fprintf(
		&builder,
		"\ntroubleshoot.enabled = %t\ntroubleshoot.allow_collector_cli_override = %t\ntroubleshoot.allow_sender_cli_override = %t\ntroubleshoot.allow_storage_cli_override = %t\ntroubleshoot.allow_trust_cli_override = %t\n",
		value.Troubleshoot.Enabled,
		value.Troubleshoot.AllowCollectorCLIOverride,
		value.Troubleshoot.AllowSenderCLIOverride,
		value.Troubleshoot.AllowStorageCLIOverride,
		value.Troubleshoot.AllowTrustCLIOverride,
	)

	encoded := []byte(builder.String())
	var parsed config.Config
    var err error
    if deployment{parsed,err=config.ParseDeploymentProposal(bytes.NewReader(encoded))}else{parsed,err=config.Parse(bytes.NewReader(encoded))}
	if err != nil {
		return nil, fmt.Errorf(
			"self-validate generated FI operational configuration: %w",
			err,
		)
	}

	if !sameApproval2OperationalConfig(parsed, value) {
		return nil, errors.New(
			"generated FI operational configuration did not round-trip exactly",
		)
	}

	return encoded, nil
}

func sameApproval2OperationalConfig(
	left config.Config,
	right config.Config,
) bool {
    if config.ResolvePublicationSettings(&left)!=nil||config.ResolvePublicationSettings(&right)!=nil{return false}
	if left.VersionID != right.VersionID ||
		len(left.GovernedRoots) != len(right.GovernedRoots) {
		return false
	}

	for index := range left.GovernedRoots {
		if left.GovernedRoots[index] != right.GovernedRoots[index] {
			return false
		}
	}

    if len(left.RootBaselines)!=len(right.RootBaselines){return false}
    for index:=range left.RootBaselines{
        if left.RootBaselines[index]!=right.RootBaselines[index]{return false}
    }
	return sameApprovedBoundedStorage(left.BoundedStorage,right.BoundedStorage) && left.ProducerResources == right.ProducerResources &&
        left.Baseline == right.Baseline &&
        left.Collector == right.Collector &&
		left.Receiver == right.Receiver &&
		left.CRLAPI == right.CRLAPI &&
		left.Sender == right.Sender &&
		left.Source == right.Source &&
		left.Spool == right.Spool &&
		left.Storage == right.Storage &&
		left.Troubleshoot == right.Troubleshoot
}

func validateApproval2OperationalConfigPlan(
	plan InstallPlan,
	proposal ConfigState,
) error {
	configCreates := 0
	sourceCreates := 0
	expectedSourceTarget := "source.id=" + strings.TrimSpace(proposal.SourceID)

	for _, action := range plan.Actions {
		if action.Authority != "CONFIG" || !planActionMutates(action.Action) {
			continue
		}

		target := strings.TrimSpace(action.Target)
		switch {
		case strings.EqualFold(target, strings.TrimSpace(proposal.Path)):
			if action.Action != planActionCreate {
				return fmt.Errorf(
					"Approval 2 operational configuration action=%s target=%s; expected CREATE",
					action.Action,
					action.Target,
				)
			}
			configCreates++
		case strings.EqualFold(target, expectedSourceTarget):
			if action.Action != planActionCreate {
				return fmt.Errorf(
					"Approval 2 source identity action=%s target=%s; expected CREATE",
					action.Action,
					action.Target,
				)
			}
			sourceCreates++
		}
	}

	if configCreates != 1 || sourceCreates != 1 {
		return fmt.Errorf(
			"Approval 2 operational configuration requires exactly one config CREATE and one source.id CREATE; config=%d source=%d",
			configCreates,
			sourceCreates,
		)
	}

	return nil
}

// The existing Approval 2 ACL contract must precede the original native
// journal boundary. Only a newly created empty FI directory is eligible.
// Restore its original descriptor before the CONFIG rollback removes it.
func sealFreshApprovedAuditDirectory(path,writerSID string,created []string)(func()error,error){
 found:=false
 for _,dir:=range created{if strings.EqualFold(filepath.Clean(dir),path){found=true;break}}
 if !found||writerSID==""{return nil,errors.New("FI fresh helper audit root is not transaction-owned")}
 info,err:=os.Lstat(path)
 if err!=nil{return nil,err}
 if err:=requireApproval2PlainDirectory(path);err!=nil{return nil,err}
 entries,err:=os.ReadDir(path)
 if err!=nil||len(entries)!=0{return nil,errors.Join(err,errors.New("FI fresh helper audit directory is not empty"))}
 prior,err:=captureNamedSecurityDescriptorSDDL(path)
 if err!=nil{return nil,err}
 restore:=func()error{
  now,err:=os.Lstat(path)
  if err!=nil||!os.SameFile(info,now){return errors.Join(err,errors.New("FI helper audit rollback identity changed"))}
  entries,err:=os.ReadDir(path)
  if err!=nil||len(entries)!=0{return errors.Join(err,errors.New("FI helper audit rollback preserves nonempty directory"))}
  return restoreNamedSecurityDescriptorFromSDDL(path,prior)
 }
 err=withEnabledProcessPrivilege("SeRestorePrivilege",func()error{return setNamedSecurityDescriptorFromSDDL(path,desiredFirstReleaseNativeCustodySDDL(writerSID))})
 if err!=nil{return nil,errors.Join(err,restore())}
 now,err:=os.Lstat(path)
 if err!=nil||!os.SameFile(info,now){return nil,errors.Join(err,restore(),errors.New("FI fresh helper audit identity changed during ACL seal"))}
 return restore,nil
}

func renderApprovedObservationResources(w *strings.Builder,p config.ProducerResourceSettings)error{
 if w==nil||!p.FiveProducerConfigured(){return errors.New("FI independent observation resources missing")}
 if err:=p.ResolveFiveProducerResources();err!=nil{return err}
 s:=p.GovernedObservation
 fmt.Fprintf(w,"governed_observation.workers_min = %d\ngoverned_observation.workers_max = %d\ngoverned_observation.max_cpu_percent = %d\n",s.MinWorkers,s.MaxWorkers,s.MaxCPUPercent)
 return nil
}
