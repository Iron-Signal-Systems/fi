// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package storagebroker

import (
	"errors"
	"reflect"
	"testing"
)

func TestStorageRecoverySequence(t *testing.T) {
	var calls []string
	stop := func(s string) error { calls = append(calls,"stop "+s); return nil }
	start := func(s string) error { calls = append(calls,"start "+s); return nil }
	verify := func() error { calls = append(calls,"verify stopped"); return nil }
	want := []string{"stop FISender","stop FIGovernedRootCollector","stop FICollector","stop FIUSNEngine","stop FISecurityEngine","verify stopped","stop FIStorageAuthority","start FIStorageAuthority","start FICollector","start FIUSNEngine","start FISecurityEngine","start FIGovernedRootCollector","start FISender"}
	if err := runStorageRecoverySequence(stop,verify,start); err != nil { t.Fatal(err) }
	if !reflect.DeepEqual(calls,want) { t.Fatalf("sequence: %v", calls) }
}

func TestStorageRecoveryNeverStartsWritersAfterFailedReconciliation(t *testing.T) {
	failure := errors.New("inventory failed")
	var starts []string
	err := runStorageRecoverySequence(func(string) error {return nil},func() error {return nil},func(s string) error {starts=append(starts,s);return failure})
	if !errors.Is(err,failure) || !reflect.DeepEqual(starts,[]string{AuthorityServiceName}) { t.Fatalf("unexpected recovery: %v %v",starts,err) }
	starts=nil
	err=runStorageRecoverySequence(func(string)error{return nil},func()error{return failure},func(s string)error{starts=append(starts,s);return nil})
	if !errors.Is(err,failure)||len(starts)!=0{t.Fatalf("unverified writers allowed recovery: %v %v",starts,err)}
}
