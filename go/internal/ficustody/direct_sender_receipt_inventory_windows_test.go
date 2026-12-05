// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import("path/filepath";"testing")

func TestDirectSenderReceiptInventoryPartition(t *testing.T){
 root:=`C:\FI-Work\collector\generation-raw`
 for _,tc:=range []struct{path string;want bool}{
  {`active-claim\intent.json`,true},
  {`active-claim\pool-handoff.json`,true},
  {`active-claim\pool-source-retired.json`,true},
  {`active-claim\.pool-receipt-open-123`,true},
  {`.claim-intent-123\intent.json`,true},
  {`pool-closed-gen1\acknowledgement.json`,true},
  {`pool-closed-gen1\.acknowledgement-open-123`,true},
  {`pool-closed-gen1\intent.json`,true},
  {`active-claim\retired-source\intent.json`,false},
  {`active-claim\snapshot\batch-data.json`,false},
  {`active-claim\sealed\generation-1\intent.json`,false},
  {`active-claim\acknowledgement.json`,false},
  {`pool-closed-gen1\arbitrary.json`,false},
  {`..\state\intent.json`,false},
 }{
  if got:=isDirectSenderReceipt(root,filepath.Join(root,tc.path));got!=tc.want{t.Fatalf("%q: %v",tc.path,got)}
 }
}
