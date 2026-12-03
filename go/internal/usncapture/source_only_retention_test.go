// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
 "errors"
 "path/filepath"
 "strings"
 "testing"
)
func TestSourceOnlyRetentionRequiresExactOriginalNativeSeed(t *testing.T){
 s:=boundedSeedFixture(t,false)
 dir:=filepath.Join(t.TempDir(),s.Source.ScopeID)
 if err:=InitializeBoundedSource(dir,s,DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 got,err:=sourceOnlyRetentionSeed(dir,s.Source)
 if err!=nil||got.WitnessSHA256!=s.WitnessSHA256{t.Fatal("source-only original seed",err)}
 r:=groupReceipt{SHA256:strings.Repeat("a",64)}
 first,err:=sourceOnlyRetentionDigest(s,r)
 if err!=nil||len(first)!=64{t.Fatal("source-only proof",err)}
 r.SHA256=strings.Repeat("b",64)
 second,err:=sourceOnlyRetentionDigest(s,r)
 if err!=nil||first==second{t.Fatal("source receipt not bound",err)}
 bad:=s.Source
 bad.JournalID="987654"
 if _,err:=sourceOnlyRetentionSeed(dir,bad);!errors.Is(err,ErrRetentionNotAuthorized){t.Fatal("foreign journal accepted",err)}
 root:=s.MonitoredRoots[0].Identity
 root.FileReferenceNumber="10"
 s.MonitoredRoots=append(s.MonitoredRoots,BoundedMonitoredRoot{Path:"governed-root",ScopeID:"governed",Identity:root})
 s.WitnessSHA256=""
 s,err=SealBoundedSourceSeed(s)
 if err!=nil{t.Fatal(err)}
 dir=filepath.Join(t.TempDir(),s.Source.ScopeID)
 if err:=InitializeBoundedSource(dir,s,DefaultMaxPendingBytes);err!=nil{t.Fatal(err)}
 if _,err:=sourceOnlyRetentionSeed(dir,s.Source);!errors.Is(err,ErrRetentionNotAuthorized){t.Fatal("governed obligation bypassed",err)}
 if _,err:=sourceOnlyRetentionDigest(s,r);!errors.Is(err,ErrRetentionNotAuthorized){t.Fatal("governed seed generated source-only proof",err)}
}
