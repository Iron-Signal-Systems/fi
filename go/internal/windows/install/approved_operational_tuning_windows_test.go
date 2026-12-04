// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import (
	"encoding/json"
	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"testing"
	"time"
)

func TestApprovedOperationalTuningRoundTripAndIsolation(t *testing.T) {
	original := config.Config{
		BoundedStorage: config.BoundedStorageSettings{WorkingMultiplier: 3},
		Collector:      config.CollectorSettings{CollectionEvery: 2 * time.Minute, SupportingRefreshEvery: 20 * time.Minute, USNEvery: 9 * time.Minute, WindowsSecurityEvery: 45 * time.Second, USNCaptureEvery: 250 * time.Millisecond},
		Receiver:       config.ReceiverSettings{Address: "receiver.iss.local:8443", Name: "receiver.iss.local", Timeout: 40 * time.Second},
		Sender:         config.SenderSettings{GenerationInterval: 4 * time.Minute, GenerationMaxEncodedBytes: 8 << 30, GenerationTransferTimeout: time.Hour, PollInterval: 3 * time.Second, RetryBackoff: 7 * time.Second, RecoveryTimeout: time.Hour},
		Spool:          config.SpoolSettings{MaxBatchRecords: 12345, MaxRecordBytes: 16 << 20, TargetBatchBytes: 64 << 20},
	}
	tuning := approvedOperationalTuning(original)
	raw, err := json.Marshal(PlanInputs{OperationalTuning: tuning})
	if err != nil {
		t.Fatal(err)
	}
	var plan PlanInputs
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	if plan.OperationalTuning != tuning || plan.ConfigEmpty() {
		t.Fatal("approved values not carried in plan")
	}
	dest := config.Config{BoundedStorage: original.BoundedStorage, Source: config.SourceSettings{ID: "native-source"}, Collector: config.CollectorSettings{USNCaptureEvery: 500 * time.Millisecond}, Receiver: config.ReceiverSettings{Address: "trusted:8443", Name: "trusted"}}
	if err := applyApprovedOperationalTuning(&dest, plan.OperationalTuning); err != nil {
		t.Fatal(err)
	}
	if approvedOperationalTuning(dest) != tuning {
		t.Fatal("operational values lost")
	}
	if dest.Source.ID != "native-source" || dest.Receiver.Address != "trusted:8443" || dest.Receiver.Name != "trusted" || dest.Collector.USNCaptureEvery != 500*time.Millisecond {
		t.Fatal("operator tuning changed source/receiver authority or independent USN controls")
	}
	bad := tuning
	bad.Spool.TargetBatchBytes = 0
	if err := applyApprovedOperationalTuning(&dest, bad); err == nil {
		t.Fatal("invalid tuning admitted")
	}
	if err := applyApprovedOperationalTuning(&config.Config{}, tuning); err == nil {
		t.Fatal("legacy layout silently changed")
	}
}
