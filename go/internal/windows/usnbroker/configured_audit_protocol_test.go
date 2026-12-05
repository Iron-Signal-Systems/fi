// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usnbroker
import("bytes";"testing";"strings")
func TestConfiguredAuditWitnessIsParameterFree(t *testing.T){
 var buf bytes.Buffer
 if err:=writeRequest(&buf,request{Operation:operationConfiguredAuditWitness});err!=nil{t.Fatal(err)}
 got,err:=readRequest(&buf)
 if err!=nil||got!=(request{Operation:operationConfiguredAuditWitness}){t.Fatalf("fixed operation: %+v %v",got,err)}
 for _,r:=range []request{
  {Operation:operationConfiguredAuditWitness,GovernedRoot:"C:\\other"},
  {Operation:operationConfiguredAuditWitness,FileReferenceNumber:1},
  {Operation:operationConfiguredAuditWitness,StartUSN:1},
  {Operation:operationConfiguredAuditWitness,SequenceNumber:1},
 }{if err:=writeRequest(&buf,r);err==nil{t.Fatal("caller-selected audit parameter accepted")}}
 if !validConfiguredAuditWitness(strings.Repeat("a",64))||validConfiguredAuditWitness(strings.Repeat("G",64)){t.Fatal("witness validation")}
}
