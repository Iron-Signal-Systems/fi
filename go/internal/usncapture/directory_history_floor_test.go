// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package usncapture

import(
 "encoding/json"
 "os"
 "path/filepath"
 "testing"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func TestCompactDirectoryFloorPreservesUnknownAndPositiveEdges(t *testing.T){
 anchor,seg,root,events:=nativeHistorySource(t)
 dir:=t.TempDir()
 h,err:=newDirectoryFloorIndex(dir,anchor,nil)
 if err!=nil{t.Fatal(err)}
 history,err:=h.buildHistory(seg)
 if err!=nil{t.Fatal(err)}
 if err:=h.applyLocked(history);err!=nil{t.Fatal(err)}
 after:=anchor;after.NextUSN=seg.Batch.NextUSN
 f:=DirectoryHistoryFloor{Version:"fi-usn-directory-history-floor/1",Original:anchor,After:after,SourceChainSHA256:strings.Repeat("a",64),Edges:[]DirectoryHistoryFloorEdge{
  {Directory:events[0].FileIdentity,Parent:events[5].ParentIdentity,USN:"160",Known:true},
  {Directory:events[1].FileIdentity,Parent:events[1].ParentIdentity,USN:"120",Known:true},
 }}
 f.SHA256,err=directoryFloorDigest(f)
 if err!=nil{t.Fatal(err)}
 raw,err:=json.Marshal(f)
 if err!=nil{t.Fatal(err)}
 got,err:=decodeDirectoryHistoryFloor(raw,f.SHA256)
 if err!=nil{t.Fatal(err)}
 restored,err:=openDirectoryHistoryAtFloor(dir,anchor,got)
 if err!=nil{t.Fatal(err)}
 // A rename-old lacking attribute bits must still invalidate an edge.
 b:=exampleBatch(anchor,200,300)
 b.Records=[]records.USNChangeObservation{
  nativeChange("210","4096","0",events[0].FileIdentity,root),
  nativeChange("220","8192","16",events[0].FileIdentity,root),
  nativeChange("230","2","32",events[2].FileIdentity,events[1].FileIdentity),
 }
 next:=Segment{Name:segmentNameMust("200"),Batch:b,SHA256:strings.Repeat("b",64)}
 v,err:=restored.buildHistory(next)
 if err!=nil||len(v.Changes)!=2||v.Changes[0].LinkKnown{t.Fatal("unknown edge not retained",err)}
 if err:=restored.applyLocked(v);err!=nil{t.Fatal(err)}
 proof,err:=restored.Resolver("root",anchor.JournalID,root)(b.Records[2])
 if err!=nil||proof.Class!=ScopeGoverned{t.Fatal("positive nested edge lost",err)}
 // No raw prefix is needed after the authority has committed a floor.
 if _,err:=os.Stat(filepath.Join(dir,seg.Name));!os.IsNotExist(err){t.Fatal("raw prefix unexpectedly exists")}
 forged:=got
 forged.Edges=append([]DirectoryHistoryFloorEdge(nil),got.Edges...)
 forged.Edges[0].Known=false
 if err:=ValidateDirectoryHistoryFloor(forged);err==nil{t.Fatal("forged edge accepted")}
 if _,err:=decodeDirectoryHistoryFloor(raw,strings.Repeat("c",64));err==nil{t.Fatal("wrong authority digest accepted")}
 // The live index may already contain later transitions. Compact only
 // the committed prefix and keep all subsequent ancestry intact.
 v2,err:=h.buildHistory(next);if err!=nil{t.Fatal(err)}
 if err:=h.applyLocked(v2);err!=nil{t.Fatal(err)}
 if err:=h.AdoptCompletedHistoryCleanup(got);err!=nil{t.Fatal("live compaction",err)}
 if len(h.seen)!=1||len(h.readWitnesses)!=1||h.floorUSN!=200{t.Fatal("old cache retained")}
 proof,err=h.Resolver("root",anchor.JournalID,root)(b.Records[2])
 if err!=nil||proof.Class!=ScopeGoverned{t.Fatal("live suffix lost",err)}
 if _,err:=h.Resolver("root",anchor.JournalID,root)(events[0]);err==nil{t.Fatal("query below compact floor accepted")}
 if err:=h.AdoptCompletedHistoryCleanup(got);err!=nil{t.Fatal("idempotent adoption",err)}
 if err:=h.AdoptCompletedHistoryCleanup(forged);err==nil{t.Fatal("modified floor accepted")}
}
