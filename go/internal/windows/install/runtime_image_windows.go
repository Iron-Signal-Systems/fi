// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"fmt"
	"path/filepath"
	"strings"
)

func expectedFIServiceExecutablePath(
	name string,
) (string, bool) {
	switch name {
	case boundedAuthorityName:
		return boundedAuthorityContract().Executable, true
	case "FICollector","FIUSNEngine","FISecurityEngine":
        return `C:\Program Files\FI\fi-collector.exe`, true
    case "FIGovernedRootCollector":
        return `C:\Program Files\FI\fi-governed-root-collector.exe`,true
    case "FIGovernedObservationEngine":
        return `C:\Program Files\FI\fi-governed-observation-engine.exe`,true
    case "FIRootConfigUpdater":
        return `C:\Program Files\FI\fi-root-config-updater.exe`, true
	case "FIUSNReader":
		return `C:\Program Files\FI\fi-usn-reader.exe`, true
	case "FIObjReader":
		return `C:\Program Files\FI\fi-obj-reader.exe`, true
	case "FICRLRefresher":
		return `C:\Program Files\FI\fi-crl-refresher.exe`, true
	case "FISender":
		return `C:\Program Files\FI\fi-sender.exe`, true
	default:
		return "", false
	}
}

func fiServiceBinaryPathForExecutable(
	name string,
	executable string,
) (string, error) {
	executable =
		strings.TrimSpace(
			executable,
		)

	if executable == "" {
		return "", fmt.Errorf(
			"service %s executable path is empty",
			name,
		)
	}

	switch name {
	case boundedAuthorityName:
		return `"` + executable + `" -storage-authority-service`, nil
	case "FICollector":
        return `"` + executable + `" -service`, nil
    case "FIUSNEngine":
        return `"`+executable+`" -usn-engine-service`,nil
    case "FISecurityEngine":
        return `"`+executable+`" -security-engine-service`,nil
    case "FIGovernedRootCollector":
        return `"`+executable+`" -governed-root-service`,nil
    case "FIGovernedObservationEngine":
        if !strings.EqualFold(filepath.Base(executable),"fi-governed-observation-engine.exe"){return "",fmt.Errorf("service %s requires its dedicated executable",name)}
        return `"`+executable+`" -governed-observation-service`,nil
    case "FIRootConfigUpdater":
        return `"`+executable+`" -root-config-updater-service`,nil

	case "FIUSNReader",
		"FIObjReader",
		"FICRLRefresher",
		"FISender":

		return `"` + executable + `"`, nil

	default:
		return "", fmt.Errorf(
			"unknown FI service %q",
			name,
		)
	}
}

func sameWindowsExecutablePath(
	left string,
	right string,
) bool {
	left =
		strings.TrimSpace(
			left,
		)

	right =
		strings.TrimSpace(
			right,
		)

	if left == "" ||
		right == "" ||
		left == notKnown ||
		right == notKnown {
		return false
	}

	return strings.EqualFold(
		filepath.Clean(
			left,
		),
		filepath.Clean(
			right,
		),
	)
}
