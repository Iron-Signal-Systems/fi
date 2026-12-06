// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"syscall"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/runtimeidentity"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/checkpoint"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/process"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/resourcejournal"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/smb"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

type walkOutput struct {
	Error                string            `json:"error,omitempty"`
	Observation          *ntfs.Observation `json:"observation,omitempty"`
	PathDisplay          string            `json:"path_display"`
	PathUTF16LEBase64URL string            `json:"path_utf16le_base64url"`
}

func main() {
    // Observation is an exclusive SCM image. Dispatch before any common
    // collector startup journaling or flag handling.
    {
        image,err:=os.Executable()
        if err!=nil{fmt.Fprintln(os.Stderr,"ERROR: resolve FI executable:",err);os.Exit(1)}
        selected,err:=governedObservationInvocation(image,os.Args[1:])
        if err!=nil{fmt.Fprintln(os.Stderr,"ERROR:",err);os.Exit(2)}
        if selected{
            if err:=runInstalledGovernedObservationEngineService();err!=nil{
                fmt.Fprintln(os.Stderr,"ERROR: FI governed observation engine:",err)
                os.Exit(1)
            }
            return
        }
    }
    // Explicit administrator recovery; never acquire a producer writer or journal a new baseline.
    if len(os.Args)>1&&os.Args[1]=="-recover-storage"{
        if len(os.Args)!=2{os.Exit(2)}
        if err:=runInstalledStorageRecovery();err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR: FI storage recovery:",err)
            os.Exit(1)
        }
        return
    }
    // Dedicated privileged control-plane service must never execute the
    // collector's startup journaling or acquire a producer writer path.
    if len(os.Args)>1&&os.Args[1]=="-storage-authority-service"{
        if len(os.Args)!=2{os.Exit(2)}
        if err:=runStorageAuthorityService();err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR: FI storage authority:",err)
            os.Exit(1)
        }
        return
    }
	if err := announceExecutable(); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
    // Independent writer modes journal only AFTER native role admission.
    // No common collector-state write occurs on a governed/USN invocation.
    if installed,_,err:=config.LoadDefault();err==nil&&installed.Storage.Layout==config.IndependentStorageLayout{
        // The admitted runtime entry point owns executable-start evidence.
    }else if err:=journalExecutableStart();err!=nil{
        fmt.Fprintln(os.Stderr,"WARNING: FI executable start was not journaled:",err)
    }

	runMode := flag.Bool("run", false, "run one configured FI collection cycle")
	serviceMode := flag.Bool("service", false, "run FI under the Windows Service Control Manager")
    securityServiceMode:=flag.Bool("security-engine-service",false,"run independent Windows Security producer under SCM")
    independentUSNMode:=flag.Bool("usn-engine-service",false,"run independent native USN engine under SCM")
    governedServiceMode:=flag.Bool("governed-root-service",false,"run independent governed-root collector under SCM")
    rootConfigPublisherMode:=flag.Bool("root-config-updater-service",false,"run privileged FI root completion metadata publisher under SCM")
	serviceCollectionEvery := flag.String("service-collection-every", "", "configured collection interval for -service, for example 1m")
	serviceSupportingRefreshEvery := flag.String("service-supporting-refresh-every", "", "supporting-source refresh interval for -service, for example 30m")
	supportingRefreshMode := flag.Bool("supporting-refresh", false, "run one bounded SMB/local/AD supporting-source refresh")
	configMode := flag.Bool("config", false, "load and show the fixed FI configuration")
	configFile := flag.Bool("config-file", false, "use the fixed FI configuration with -collect-path")
	collectPath := flag.Bool("collect-path", false, "show complete NTFS collection")
	collectID := flag.Bool("collect-id", false, "show complete NTFS collection by NTFS object identity")
	walkRoot := flag.Bool("walk-root", false, "recursively collect a governed NTFS root")
	perfRoot := flag.Bool("perf-root", false, "measure FI collection on a governed NTFS root")
	identity := flag.Bool("identity", false, "show NTFS identity")
	metadata := flag.Bool("metadata", false, "show NTFS metadata")
	ads := flag.Bool("ads", false, "show streams and ADS")
	shares := flag.Bool("shares", false, "show local SMB share state and share security")
	collectorIdentity := flag.Bool("collector-identity", false, "show FI process identity and token facts")
	baselineRoot := flag.Bool("baseline-root", false, "collect FI process identity, local SMB shares, and one governed NTFS root")
    rootEvaluationMode:=flag.Bool("root-evaluation",false,"run one governed-root evaluation in a SEPARATE background process")
    rootReevaluationMode:=flag.Bool("root-reevaluation",false,"explicitly request a NEW governed-root evaluation run")
    serverBaselineMode:=flag.Bool("server-baseline",false,"run independent server-wide NTFS volume baseline in a separate OS process")
    serverReevaluationMode:=flag.Bool("server-reevaluation",false,"explicit new server-wide volume re-evaluation; does not affect live USN cursor")
	freshVolumeSourceMode := flag.Bool("usn-volume-bootstrap", false, "initialize new one-owner-per-volume raw USN source anchors after all governed verified baselines on an FI-free host")
	baselineSpoolRootMode := flag.Bool("baseline-spool-root", false, "capture a pre-baseline USN anchor, write a verified hashed baseline, then initialize the checkpoint to that anchor")
	usnStateMode := flag.Bool("usn-state", false, "show current NTFS USN journal state for the governed-root volume")
	usnReadMode := flag.Bool("usn-read", false, "read one bounded NTFS USN journal batch from a starting USN")
	usnReobserveMode := flag.Bool("usn-reobserve", false, "read one bounded USN batch and freshly observe each distinct changed object by NTFS file ID")
	usnOperationMode := flag.Bool("usn-operation", false, "journal one bounded USN read and re-observation operation")
	usnNextMode := flag.Bool("usn-next", false, "read one checkpoint-driven USN batch and freshly observe changed objects")
	usnSpoolNextMode := flag.Bool("usn-spool-next", false, "read checkpoint-driven USN changes into verified local batches and advance after verification")
	spoolRootMode := flag.Bool("spool-root", false, "collect one governed NTFS root into verified local batches")
	spoolVerifyMode := flag.Bool("spool-verify", false, "verify one finalized FI batch manifest and data file")
	usnCheckpointInitMode := flag.Bool("usn-checkpoint-init", false, "initialize FI local USN checkpoint state after a known baseline")
	usnCheckpointStatusMode := flag.Bool("usn-checkpoint-status", false, "compare FI local USN checkpoint state with the current governed root and journal")

	flag.Parse()

	if *configFile && !*collectPath {
		printUsage()
		os.Exit(2)
	}

	modeCount := 0
	for _, selected := range []bool{
		*runMode,
		*serviceMode,
        *governedServiceMode,
        *independentUSNMode,
        *securityServiceMode,
        *rootConfigPublisherMode,
		*supportingRefreshMode,
		*configMode,
		*collectPath,
		*collectID,
		*walkRoot,
		*perfRoot,
		*identity,
		*metadata,
		*ads,
		*shares,
		*collectorIdentity,
		*baselineRoot,
        *rootEvaluationMode,
        *rootReevaluationMode,
        *serverBaselineMode,
        *serverReevaluationMode,
		*baselineSpoolRootMode,
        *freshVolumeSourceMode,
		*usnStateMode,
		*usnReadMode,
		*usnReobserveMode,
		*usnOperationMode,
		*usnNextMode,
		*usnSpoolNextMode,
		*spoolRootMode,
		*spoolVerifyMode,
		*usnCheckpointInitMode,
		*usnCheckpointStatusMode,
	} {
		if selected {
			modeCount++
		}
	}

	if modeCount != 1 {
		printUsage()
		os.Exit(2)
	}
	if !*serviceMode &&
		(*serviceCollectionEvery != "" || *serviceSupportingRefreshEvery != "") {
		printUsage()
		os.Exit(2)
	}

    if installed,_,err:=config.LoadDefault();err==nil&&installed.Storage.Layout==config.IndependentStorageLayout{
        if *serviceMode{
            if flag.NArg()!=0||*serviceCollectionEvery!=""||*serviceSupportingRefreshEvery!=""{printUsage();os.Exit(2)}
            if err:=runIndependentServerCollectorService();err!=nil{
                fmt.Fprintln(os.Stderr,"ERROR: independent server collector:",err)
                os.Exit(1)
            }
            return
        }
        // Legacy write modes cannot acquire any independent producer
        // namespace or invoke a combined collector/source runtime.
        if *runMode||*supportingRefreshMode||*baselineSpoolRootMode||
            *freshVolumeSourceMode||*usnCheckpointInitMode||*usnOperationMode||
            *usnNextMode||*usnSpoolNextMode||*spoolRootMode{
            fmt.Fprintln(os.Stderr,"ERROR: legacy mutable command is not admitted in independent custody")
            os.Exit(2)
        }
    }
    if *securityServiceMode {
        if flag.NArg()!=0{printUsage();os.Exit(2)}
        if err:=runIndependentSecurityEngineService();err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR: independent Security engine:",err)
            os.Exit(1)
        }
        return
    }
    if *independentUSNMode {
        if flag.NArg()!=0{printUsage();os.Exit(2)}
        if err:=runIndependentUSNEngineService();err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR: independent USN engine:",err)
            os.Exit(1)
        }
        return
    }

	// Commands that can write FI-owned spool, checkpoint, supporting state, or
	// operation-journal data must not overlap on one collector host. Read-only
	// diagnostics remain available while the service/runtime owns collection.
	switch {
	case *runMode,
		*serviceMode,
		*supportingRefreshMode,
		*baselineSpoolRootMode,
        *freshVolumeSourceMode,
		*usnCheckpointInitMode,
		*usnOperationMode,
		*usnNextMode,
		*usnSpoolNextMode,
		*spoolRootMode:
		ownership, err := runtimeowner.Acquire()
		if err != nil {
            if *serviceMode {
                recordFICollectorStartupFailureFromInstalledConfig(
                    "runtime-ownership", err)
            }
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		defer func() {
			if err := ownership.Close(); err != nil {
				fmt.Fprintln(
					os.Stderr,
					"WARNING: FI collector runtime ownership close failed:",
					err,
				)
			}
		}()
	}

	switch {
    case *governedServiceMode:
        if flag.NArg()!=0{printUsage();os.Exit(2)}
        if err:=runGovernedRootCollectorService();err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR: governed root collector service:",err)
            os.Exit(1)
        }
        return
    case *rootConfigPublisherMode:
        if flag.NArg()!=0{printUsage();os.Exit(2)}
        if err:=runRootConfigUpdaterService();err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR: root config updater service:",err)
            os.Exit(1)
        }
        return
	case *runMode:
		if flag.NArg() != 0 {
			printUsage()
			os.Exit(2)
		}
		runConfiguredCollector()
		return

	case *serviceMode:
		if flag.NArg() != 0 {
			printUsage()
			os.Exit(2)
		}
		snapshot, collectionInterval, supportingRefreshInterval, err :=
			resolveServiceConfiguration(
				*serviceCollectionEvery,
				*serviceSupportingRefreshEvery,
			)
		if err != nil {
            recordFICollectorStartupFailureFromInstalledConfig(
                "service-configuration", err)
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(2)
		}
		if err := runWindowsService(
			snapshot,
			collectionInterval,
			supportingRefreshInterval,
		); err != nil {
            recordFICollectorStartupFailure(
                snapshot.StateDir, "service-dispatch", err)
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	case *supportingRefreshMode:
		if flag.NArg() != 0 {
			printUsage()
			os.Exit(2)
		}
		summary, err := writeSupportingSourceRefresh(context.Background())
		writeIndentedJSON(summary)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return

	case *collectPath && *configFile:
		if flag.NArg() != 0 {
			printUsage()
			os.Exit(2)
		}
		runConfiguredCollection()
		return

	case *configMode:
		if flag.NArg() != 0 {
			printUsage()
			os.Exit(2)
		}
		runConfig()
		return

    case *freshVolumeSourceMode:
        if flag.NArg()!=0 {
            printUsage()
            os.Exit(2)
        }
        result,err:=initializeFreshUSNVolumeSources(context.Background())
        writeIndentedJSON(result)
        if err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR:",err)
            os.Exit(1)
        }
        return

	case *baselineSpoolRootMode:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		runBaselineSpoolRoot(flag.Arg(0))
		return

	case *usnCheckpointInitMode:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		statePath, err := checkpoint.DefaultPath("manual-test")
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		initialization, err := checkpoint.Initialize(context.Background(), "manual-test", flag.Arg(0), statePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		writeIndentedJSON(initialization)
		return

	case *usnCheckpointStatusMode:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		statePath, err := checkpoint.DefaultPath("manual-test")
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		assessment, err := checkpoint.Check(context.Background(), "manual-test", flag.Arg(0), statePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		writeIndentedJSON(struct {
			StatePath  string                          `json:"state_path"`
			Assessment checkpoint.ContinuityAssessment `json:"assessment"`
		}{statePath, assessment})
		return

	case *usnNextMode:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		runUSNNext(flag.Arg(0))
		return

	case *usnSpoolNextMode:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		runUSNSpoolNext(flag.Arg(0))
		return

	case *spoolRootMode:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		runSpoolRoot(flag.Arg(0))
		return

	case *spoolVerifyMode:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		runSpoolVerify(flag.Arg(0))
		return

	case *usnOperationMode:
		if flag.NArg() != 2 {
			printUsage()
			os.Exit(2)
		}
		result, err := usn.ReadAndReobserveJournaled(context.Background(), "manual-test", flag.Arg(0), flag.Arg(1))
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		writeIndentedJSON(result)
		return

	case *usnReobserveMode:
		if flag.NArg() != 2 {
			printUsage()
			os.Exit(2)
		}
		batch, err := usn.ReadAndReobserve(context.Background(), "manual-test", flag.Arg(0), flag.Arg(1))
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		writeIndentedJSON(batch)
		return

	case *usnStateMode:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		state, err := usn.QueryJournal(context.Background(), "manual-test", flag.Arg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		writeIndentedJSON(state)
		return

	case *usnReadMode:
		if flag.NArg() != 2 {
			printUsage()
			os.Exit(2)
		}
		batch, err := usn.ReadJournal(context.Background(), "manual-test", flag.Arg(0), flag.Arg(1))
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		writeIndentedJSON(batch)
		return

    case *serverBaselineMode,*serverReevaluationMode:
        if flag.NArg()!=1 {printUsage();os.Exit(2)}
        if err:=runOneShotServerBaseline(context.Background(),flag.Arg(0),*serverReevaluationMode);err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR: independent server baseline:",err)
            os.Exit(1)
        }
        return
	case *rootEvaluationMode,*rootReevaluationMode:
        if flag.NArg()!=1 {printUsage();os.Exit(2)}
        if err:=runOneShotRootEvaluation(context.Background(),flag.Arg(0),*rootReevaluationMode);err!=nil{
            fmt.Fprintln(os.Stderr,"ERROR: one-shot root evaluation:",err)
            os.Exit(1)
        }
        return
    case *baselineRoot:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		runBaselineRoot(flag.Arg(0))
		return

	case *collectorIdentity:
		if flag.NArg() != 0 {
			printUsage()
			os.Exit(2)
		}
		runCollectorIdentity()
		return

	case *shares:
		if flag.NArg() != 0 {
			printUsage()
			os.Exit(2)
		}
		runShares()
		return

	case *walkRoot:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		runWalk(flag.Arg(0))
		return

	case *perfRoot:
		if flag.NArg() != 1 {
			printUsage()
			os.Exit(2)
		}
		runPerformance(flag.Arg(0))
		return

	case *collectID:
		if flag.NArg() != 3 {
			printUsage()
			os.Exit(2)
		}
		observation, err := ntfs.CollectFileReference(
			context.Background(),
			"manual-test",
			flag.Arg(0),
			records.NTFSObjectIdentity{
				MethodVersion:       ntfs.IdentityMethodVersion,
				FileReferenceNumber: flag.Arg(1),
				SequenceNumber:      flag.Arg(2),
			},
		)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		writeIndentedJSON(observation)
		return
	}

	if flag.NArg() != 2 {
		printUsage()
		os.Exit(2)
	}

	var (
		observation ntfs.Observation
		err         error
	)
	switch {
	case *collectPath:
		observation, err = ntfs.CollectPath(
			context.Background(),
			"manual-test",
			flag.Arg(0),
			flag.Arg(1),
		)
	default:
		// Focused diagnostic views do not need to read the file's content.
		observation, err = ntfs.CollectPathStructural(
			context.Background(),
			"manual-test",
			flag.Arg(0),
			flag.Arg(1),
		)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}

	var output any

	switch {
	case *collectPath:
		output = observation
	case *identity:
		output = struct {
			Volume any `json:"volume_identity"`
			Object any `json:"object_identity"`
			Path   any `json:"path_binding"`
		}{
			observation.VolumeIdentity,
			observation.ObjectIdentity,
			observation.PathBinding,
		}
	case *metadata:
		output = observation.Metadata
	case *ads:
		output = observation.StreamInventory
	}

	writeIndentedJSON(output)
}

func runConfiguredCollection() {
	value, _, err := config.LoadDefault()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}

	for _, governedRoot := range value.GovernedRoots {
		runWalk(governedRoot)
	}
}

func runConfig() {
	value, path, err := config.LoadDefault()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}

	writeIndentedJSON(struct {
		ConfigPath    string   `json:"config_path"`
		VersionID     string   `json:"version_id"`
		GovernedRoots []string `json:"governed_roots"`
	}{
		ConfigPath:    path,
		VersionID:     value.VersionID,
		GovernedRoots: value.GovernedRoots,
	})
}

func announceExecutable() error {
	executable, err := runtimeidentity.CurrentExecutable()
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "FI executable:", executable.Path)
	fmt.Fprintln(os.Stderr, "FI executable SHA-256:", executable.SHA256)
	return nil
}

func journalExecutableStart() error {
	path, err := resourcejournal.DefaultPath("manual-test")
	if err != nil {
		return err
	}
	return resourcejournal.AppendExecutableStart(path, "manual-test")
}

func writeIndentedJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func pathUTF16LEBase64URL(path string) (string, error) {
	units, err := syscall.UTF16FromString(path)
	if err != nil {
		return "", err
	}
	units = units[:len(units)-1]

	encoded := make([]byte, len(units)*2)
	for index, unit := range units {
		binary.LittleEndian.PutUint16(encoded[index*2:], unit)
	}
	return base64.RawURLEncoding.EncodeToString(encoded), nil
}

func printUsage() {
    fmt.Println("  fi-security-engine.exe -security-engine-service # SCM only; independent Security producer")
	fmt.Println("usage:")
    fmt.Println(`  fi-collector.exe -recover-storage # elevated; controlled custody reconciliation and resume`)
	fmt.Println(`  fi-collector.exe -run`)
    fmt.Println(`  fi-governed-root-collector.exe -governed-root-service # SCM only; independent governed collector`)
	fmt.Println(`  fi-collector.exe -service -service-collection-every <duration> -service-supporting-refresh-every <duration>`)
	fmt.Println(`  fi-collector.exe -supporting-refresh`)
	fmt.Println(`  fi-collector.exe -config`)
	fmt.Println(`  fi-collector.exe -collect-path -config-file`)
	fmt.Println(`  fi-collector.exe -collect-path       <governed-root> <target>`)
	fmt.Println(`  fi-collector.exe -collect-id         <governed-root> <file-reference-number> <sequence-number>`)
	fmt.Println(`  fi-collector.exe -walk-root          <governed-root>`)
	fmt.Println(`  fi-collector.exe -perf-root          <governed-root>`)
	fmt.Println(`  fi-collector.exe -identity           <governed-root> <target>`)
	fmt.Println(`  fi-collector.exe -metadata           <governed-root> <target>`)
	fmt.Println(`  fi-collector.exe -ads                <governed-root> <target>`)
	fmt.Println(`  fi-collector.exe -shares`)
	fmt.Println(`  fi-collector.exe -collector-identity`)
	fmt.Println(`  fi-collector.exe -baseline-root      <governed-root>`)
    fmt.Println(`  fi-collector.exe -root-evaluation    <governed-root> # service-owned, initial one-shot`)
    fmt.Println(`  fi-collector.exe -root-reevaluation  <governed-root> # explicitly requested new run`)
    fmt.Println(`  fi-server-baseline.exe -server-baseline <volume-root> # independently verified initial server scan`)
    fmt.Println(`  fi-server-baseline.exe -server-reevaluation <volume-root> # explicit new server scan`)
    fmt.Println(`  fi-collector.exe -usn-volume-bootstrap   # ONLY on FI-free, authorized fresh install`)
	fmt.Println(`  fi-collector.exe -baseline-spool-root <governed-root>`)
	fmt.Println(`  fi-collector.exe -usn-state          <governed-root>`)
	fmt.Println(`  fi-collector.exe -usn-read           <governed-root> <start-usn>`)
	fmt.Println(`  fi-collector.exe -usn-reobserve      <governed-root> <start-usn>`)
	fmt.Println(`  fi-collector.exe -usn-operation      <governed-root> <start-usn>`)
	fmt.Println(`  fi-collector.exe -usn-next           <governed-root>`)
	fmt.Println(`  fi-collector.exe -usn-spool-next     <governed-root>`)
	fmt.Println(`  fi-collector.exe -spool-root         <governed-root>`)
	fmt.Println(`  fi-collector.exe -spool-verify       <manifest-path>`)
	fmt.Println(`  fi-collector.exe -usn-checkpoint-init   <governed-root>`)
	fmt.Println(`  fi-collector.exe -usn-checkpoint-status <governed-root>`)
}

func runWalk(governedRoot string) {
	// Walk output is JSON Lines. PathDisplay is human convenience only. The exact
	// Windows path is PathUTF16LEBase64URL and is losslessly reconstructed from
	// the Go Windows WTF-8 string before JSON encoding.
	encoder := json.NewEncoder(os.Stdout)

	err := ntfs.WalkGovernedRoot(
		context.Background(),
		"manual-test",
		governedRoot,
		func(
			path string,
			observation ntfs.Observation,
			objectErr error,
		) error {
			exactPath, err := pathUTF16LEBase64URL(path)
			if err != nil {
				return err
			}

			output := walkOutput{
				PathDisplay:          path,
				PathUTF16LEBase64URL: exactPath,
			}
			if observation.ObservedAt != "" {
				output.Observation = &observation
			}
			if objectErr != nil {
				output.Error = objectErr.Error()
			}
			return encoder.Encode(output)
		},
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func runShares() {
	snapshot, err := smb.CollectLocalShares(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}

	writeIndentedJSON(snapshot)
}

func runCollectorIdentity() {
	observation, err := process.CurrentIdentity()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}

	writeIndentedJSON(observation)
}
