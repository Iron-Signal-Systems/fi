// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFICollectorFirstStartErrorIsDurableAndNamesFailedStage(t *testing.T) {
	root := t.TempDir()
	recordFICollectorStartupFailure(root, "native-source-startup",
		errors.New("original NTFS journal witness failed"))
	file, err := os.Open(filepath.Join(root, serviceRuntimeLogName))
	if err != nil { t.Fatalf("no fsynced FI startup journal: %v", err) }
	defer file.Close()
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() { t.Fatalf("missing startup failure record: %v", scanner.Err()) }
	var record serviceRuntimeRecord
	if err := json.Unmarshal(scanner.Bytes(), &record); err != nil { t.Fatal(err) }
	if record.RecordKind != "ServiceStartupFailed" ||
		record.Outcome != serviceOutcomeFailed ||
		record.Version != serviceRuntimeVersion ||
		!strings.Contains(record.Error, "native-source-startup: original NTFS journal witness failed") {
		t.Fatalf("FICollector failed without native diagnostic evidence: %+v", record)
	}
}
