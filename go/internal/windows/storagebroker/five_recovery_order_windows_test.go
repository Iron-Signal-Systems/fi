// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import ("reflect";"testing")

func TestFiveProducerStorageRecoverySequence(t *testing.T){
 var got []string
 err:=runStorageRecoverySequenceForInventory(func(s string)error{got=append(got,"stop:"+s);return nil},func()error{got=append(got,"verify");return nil},func(s string)error{got=append(got,"start:"+s);return nil},true)
 want:=[]string{"stop:FISender","stop:FIGovernedObservationEngine","stop:FIGovernedRootCollector","stop:FICollector","stop:FIUSNEngine","stop:FISecurityEngine","verify","stop:"+AuthorityServiceName,"start:"+AuthorityServiceName,"start:FICollector","start:FIUSNEngine","start:FISecurityEngine","start:FIGovernedRootCollector","start:FIGovernedObservationEngine","start:FISender"}
 if err!=nil||!reflect.DeepEqual(got,want){t.Fatalf("recovery order %v: %v",got,err)}
}
