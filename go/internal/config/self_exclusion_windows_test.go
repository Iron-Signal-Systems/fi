// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package config

import "testing"

func TestWindowsSelfExclusionConfiguredAndRetainedRoots(t *testing.T){
 c:=Config{Storage:StorageSettings{InstallRoot:`C:\Program Files\FI`,DataRoot:`C:\ProgramData\FI`,CustodyRoot:`C:\ProgramData\FI\custody`},BoundedStorage:BoundedStorageSettings{Volumes:[]WorkingVolumeSettings{{Drive:"G",Root:`G:\FI-Work`}},PoolPath:`G:\FI-Pool`}}
 roots:=c.WindowsSelfExclusionRoots()
 for _,tc:=range []struct{path string;want bool}{
  {`C:\Program Files\FI\fi-sender.exe`,true},
  {`C:\ProgramData\FI\install\install.log`,true},
  {`C:\ProgramData\FI-retained-20261201T221534Z-497d0e6c85e7f449efd378c2\custody\spool\batch.jsonl`,true},
  {`G:\FI-Work-retained-20261204T224439Z-5ecf314ba981537ca027327d\usn\capture`,true},
  {`G:\FI-Pool\generation-1`,true},
  {`G:\FI-Test\customer.txt`,false},
  {`C:\ProgramData\FI-retained-customer\file.txt`,false},
  {`C:\Users\FI-retained-20261201T221534Z-497d0e6c85e7f449efd378c2\file.txt`,false},
  {`G:\FI-Work-retained-20261304T224439Z-5ecf314ba981537ca027327d\file.txt`,false},
  {`G:\FI-Poolish\customer.txt`,false},
 }{
  if got:=WindowsFIInternalNamespace(tc.path,roots);got!=tc.want{t.Errorf("%q got %t want %t",tc.path,got,tc.want)}
 }
}
