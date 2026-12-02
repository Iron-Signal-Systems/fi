// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/privilegedaudit"
)

const (
	collectorWorkDirectoryACLLabel = "FI collector work directory"
	generationRawDirectoryACLLabel = "FI raw generation directory"
	spoolParentDirectoryACLLabel   = "FI active spool parent directory"
)

func approval2OperationalDirectoryPaths(
	proposal ConfigState,
	handoff approval1PKIHandoff,
) ([]string, error) {
	workDir, err :=
		collectorWorkDirectoryPath(
			proposal.SpoolDir,
		)
	if err != nil {
		return nil, fmt.Errorf(
			"derive FI collector work directory from approved spool path: %w",
			err,
		)
	}

	directories := []string{
		filepath.Dir(
			proposal.Path,
		),
		proposal.SpoolDir,
		workDir,
		filepath.Join(
			filepath.Dir(workDir),
			"generation-raw",
		),
		proposal.StageDir,
		proposal.StateDir,
	}

    if proposal.StorageLayout=="independent-v1"{
        // The independent fresh transaction exclusively creates its entire
        // custody namespace. Ordinary directory preparation owns only the
        // outside config, helper audit and transport trust roots.
        directories=[]string{filepath.Dir(proposal.Path),filepath.Dir(proposal.CustodyRoot)}
    }
    if proposal.USNMode=="volume-source-v1"{
        if strings.TrimSpace(proposal.CustodyRoot)==""||
            strings.TrimSpace(proposal.USNCaptureDir)==""{
            return nil,errors.New("FI v1 native source requires one explicit protected custody root and volumes child")
        }
        // Root MUST be provisioned explicitly, ahead of all four native
        // protected writer children and their collector work directories.
        // The installer DACL transaction seals each before service startup.
        if proposal.StorageLayout!="independent-v1"{
            directories=append([]string{proposal.CustodyRoot},directories...)
            directories=append(directories,proposal.USNCaptureDir)
        }
        auditDir,err:=privilegedaudit.Directory()
        if err!=nil{return nil,fmt.Errorf("derive isolated FIUSNReader audit custody: %w",err)}
        // A separate top-level FI tree, never within the protected
        // original-source custody owned exclusively by FICollector.
        if strings.EqualFold(filepath.Clean(auditDir),filepath.Clean(proposal.CustodyRoot))||
           strings.HasPrefix(strings.ToLower(filepath.Clean(auditDir))+string(filepath.Separator),strings.ToLower(filepath.Clean(proposal.CustodyRoot))+string(filepath.Separator))||
           strings.HasPrefix(strings.ToLower(filepath.Clean(proposal.CustodyRoot))+string(filepath.Separator),strings.ToLower(filepath.Clean(auditDir))+string(filepath.Separator)){
            return nil,errors.New("FI privileged helper audit directory overlaps collector custody")
        }
        directories=append(directories,auditDir)
    }
	if handoff.complete() {
		directories = append(
			directories,
			filepath.Dir(
				handoff.CRLDestinationPath,
			),
		)
	}

	return directories, nil
}

func collectorWorkDirectoryPath(
	spoolDir string,
) (string, error) {
	spoolDir =
		strings.TrimSpace(
			spoolDir,
		)

	if spoolDir == "" {
		return "", errors.New(
			"FI spool directory is empty",
		)
	}

	spoolDir =
		filepath.Clean(
			spoolDir,
		)

	if !filepath.IsAbs(
		spoolDir,
	) {
		return "", fmt.Errorf(
			"FI spool directory is not absolute: %q",
			spoolDir,
		)
	}

	_, err :=
		os.Lstat(
			spoolDir,
		)

	switch {
	case err == nil:
		workDir, resolveErr :=
			spool.CollectorWorkDir(
				spoolDir,
			)
		if resolveErr != nil {
			return "", fmt.Errorf(
				"resolve physical FI collector work directory: %w",
				resolveErr,
			)
		}

		return filepath.Clean(
			workDir,
		), nil

	case errors.Is(
		err,
		os.ErrNotExist,
	):
		workDir, deriveErr :=
			spool.CollectorWorkPath(
				spoolDir,
			)
		if deriveErr != nil {
			return "", fmt.Errorf(
				"derive FI collector work directory: %w",
				deriveErr,
			)
		}

		return filepath.Clean(
			workDir,
		), nil

	default:
		return "", fmt.Errorf(
			"inspect configured FI spool directory %s: %w",
			spoolDir,
			err,
		)
	}
}

func collectorWorkDirectoryTarget(
	spoolDir string,
) string {
	path, err :=
		collectorWorkDirectoryPath(
			spoolDir,
		)
	if err != nil {
		return ""
	}

	return path
}

func spoolParentDirectoryTarget(spoolDir string) string {
	workDir := collectorWorkDirectoryTarget(spoolDir)
	if workDir == "" {
		return ""
	}

	return filepath.Dir(workDir)
}

func generationRawDirectoryTarget(spoolDir string) string {
	parent := spoolParentDirectoryTarget(spoolDir)
	if parent == "" {
		return ""
	}

	return filepath.Join(parent, "generation-raw")
}
