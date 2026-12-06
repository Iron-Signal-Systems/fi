// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

func TestSecurityCoverageBulkRejectsInvalidInput(t *testing.T) {
	profile := &ingestStageProfile{}
	state := newSecurityCoverageBulkState(profile)
	current := records.WindowsSecurityCoverageObservation{
		ObservedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		CollectionMethod: records.WindowsSecurityCollectionMethod,
		Status:           records.WindowsSecurityCoverageReady,
	}

	tests := []struct {
		name   string
		kind   string
		value  records.WindowsSecurityCoverageObservation
		bytes  int
		source int64
		want   string
	}{
		{"invalid-source", "WindowsSecurityCoverage", current, 50, 0, "incomplete"},
		{"invalid-kind", "WindowsSecurityEvent", current, 50, 1, "incomplete"},
		{"invalid-bytes", "WindowsSecurityCoverage", current, 0, 1, "incomplete"},
		{"missing-policies", "WindowsSecurityCoverage", current, 50, 1, "validate"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload, err := json.Marshal(test.value)
			if err != nil {
				t.Fatal(err)
			}
			prepared := SourceRecord{
				Record:      spool.Record{RecordKind: test.kind, Payload: payload},
				RecordBytes: test.bytes,
			}
			err = state.add(context.Background(), nil, test.source, prepared)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q rejection, got %v", test.want, err)
			}
			if len(state.pending) != 0 {
				t.Fatal("invalid record was buffered")
			}
		})
	}
}

func TestSecurityCoverageBulkEmptyFlush(t *testing.T) {
	state := newSecurityCoverageBulkState(&ingestStageProfile{})
	if err := state.flush(context.Background(), nil); err != nil {
		t.Fatalf("empty flush: %v", err)
	}
	if state.profile.CoverageBulk.Records != 0 || state.profile.CoverageBulk.Chunks != 0 {
		t.Fatalf("unexpected empty-flush counters: %+v", state.profile.CoverageBulk)
	}
}

func TestSecurityCoverageRootCursorPreservesSignedOrder(t *testing.T) {
    roots:=[]records.WindowsSecurityRootAuditCoverage{
        {ScopeID:"first",GovernedRoot:"C:\\FI",SACLState:"Present",RecommendedChangeAuditPresent:true},
        {ScopeID:"second",GovernedRoot:"D:\\FI",SACLState:"Error",ReasonCode:"NotKnown"},
    }
    cursor:=&securityCoverageRootCursor{pending:[]securityCoverageBulkRecord{
        {sourceRecordID:101},
        {sourceRecordID:108,value:records.WindowsSecurityCoverageObservation{Roots:roots}},
        {sourceRecordID:115},
        {sourceRecordID:122,value:records.WindowsSecurityCoverageObservation{Roots:roots[:1]}},
    }}
    if _,err:=cursor.Values();err==nil{t.Fatal("Values before Next accepted")}
    wantIDs:=[]int64{108,108,122}
    wantOrdinals:=[]int{1,2,1}
    wantScopes:=[]string{"first","second","first"}
    n:=0
    for cursor.Next(){
        row,err:=cursor.Values()
        if err!=nil{t.Fatal(err)}
        if n>=len(wantIDs)||len(row)!=8||row[0]!=wantIDs[n]||row[1]!=wantOrdinals[n]||row[2]!=wantScopes[n]{
            t.Fatalf("root COPY order/identity mismatch: %v",row)
        }
        n++
    }
    if n!=len(wantIDs)||cursor.Err()!=nil{t.Fatalf("root COPY cardinality mismatch: %d",n)}
    if _,err:=cursor.Values();err==nil{t.Fatal("Values after exhaustion accepted")}
}
