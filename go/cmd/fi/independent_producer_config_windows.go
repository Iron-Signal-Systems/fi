// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
	"errors"
	"strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/runtimeowner"
)

// independentProducerConfig derives exact per-process writer paths from the
// installed common custody anchor. No environment variable or caller-provided
// spool path may choose a peer's namespace. The common operational config is
// copied; it is never rewritten by a producer. Native installer/ACL admission
// must precede activation; this projection is not itself a native proof.
type independentProducerConfig struct {
	paths ficustody.ProducerLayout
	policy spool.Policy
	operational config.Config
}

func deriveIndependentProducerConfig(base config.Config, id ficustody.ProducerID) (independentProducerConfig, error) {
	if base.VersionID != config.Version11 || base.Collector.USNMode != "volume-source-v1" ||
		base.Source.ID == "" || base.Storage.CustodyRoot == "" {
		return independentProducerConfig{}, errors.New("FI independent producer requires installed v1 source authority")
	}
	if base.Spool.MaxBatchRecords <= 0 || base.Spool.MaxRecordBytes <= 0 || base.Spool.TargetBatchBytes <= 0 {
		return independentProducerConfig{}, errors.New("FI independent producer requires configured spool limits")
	}
	layout, err := ficustody.NewIndependentWindowsLayout(base.Storage.CustodyRoot)
	if err != nil {
		return independentProducerConfig{}, err
	}
	p, err := layout.Producer(id)
	if err != nil {
		return independentProducerConfig{}, err
	}
	if err := layout.VerifyProducer(p); err != nil {
		return independentProducerConfig{}, err
	}
	// A producer may consume only its own writer paths. Sender stage is
	// exclusively owned by FISender; no producer uses the legacy stage.
	value := base
	value.GovernedRoots = append([]string(nil), base.GovernedRoots...)
	value.RootBaselines = append([]config.GovernedRootBaseline(nil), base.RootBaselines...)
	value.Storage.CustodyRoot = layout.Root()
	value.Storage.StateDir = p.State
	value.Storage.SpoolDir = p.Spool
	value.Storage.StageDir = ""
	value.Storage.USNCaptureDir = p.Capture
	return independentProducerConfig{
		paths: p,
		operational: value,
		policy: spool.Policy{
			Directory: p.Spool,
			ReleaseDirectory: p.Release,
			MaxBatchRecords: base.Spool.MaxBatchRecords,
			MaxRecordBytes: base.Spool.MaxRecordBytes,
			TargetBatchBytes: base.Spool.TargetBatchBytes,
		},
	}, nil
}

// activateIndependentProducerSpoolPolicy is a once-per-process policy bind,
// not a scheduler switch. Call only after checking the installed role's
// native custody and identity. A legacy policy already bound in this
// process must fail, rather than silently switching writer directories.
func activateIndependentProducerSpoolPolicy(p independentProducerConfig) error {
	layout, err := ficustody.NewIndependentWindowsLayout(p.operational.Storage.CustodyRoot)
	if err != nil {
		return err
	}
	if err := layout.VerifyProducer(p.paths); err != nil {
		return err
	}
	if !strings.EqualFold(p.operational.Storage.StateDir, p.paths.State) ||
		p.operational.Storage.SpoolDir != p.paths.Spool ||
		p.operational.Storage.StageDir != "" ||
		p.operational.Storage.USNCaptureDir != p.paths.Capture ||
		p.policy.Directory != p.paths.Spool ||
		p.policy.ReleaseDirectory != p.paths.Release {
		return errors.New("FI independent producer runtime policy escaped exact ownership")
	}
	return spool.ConfigurePolicy(p.policy)
}

// Admit the installed role before binding its spool and private state.
// Legacy configurations are not implicitly upgraded by a process.
func prepareIndependentProducerRuntime(base config.Config,id ficustody.ProducerID)(independentProducerConfig,error){
 if base.Storage.Layout!=config.IndependentStorageLayout{
  return independentProducerConfig{},errors.New("FI independent runtime requires explicit independent-v1 configuration")
 }
 p,err:=deriveIndependentProducerConfig(base,id)
 if err!=nil{return p,err}
 if err:=runtimeowner.BindIndependentProducerState(base,id);err!=nil{return p,err}
 if err:=activateIndependentProducerSpoolPolicy(p);err!=nil{return p,err}
 return p,nil
}
