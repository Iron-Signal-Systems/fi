//go:build fi_c1_sor_dev

package recordingest

import (
    "encoding/json"
    "testing"
    "time"
)

func TestC1GenerationPerformanceSnapshot(t *testing.T){
    w:=&privateC1FiveSQL{parentRows:10,parentHandoffs:2,parentCopyWall:time.Millisecond,maxWorkers:32,peakWorkers:4}
    for f:=privateP6Family(0);f<privateP6FamilyCount;f++{
        w.lanes[f]=&privateC1SQLLane{family:f}
    }
    w.lanes[privateP6Security].committed=10
    w.lanes[privateP6Security].securityCopies.Events=10
    w.lanes[privateP6Security].securityCopies.Fields=150
    p:=w.generationPerformance()
    if p.SourceParent["copy_ns"]!=1000000||p.Families["Security"]["rows"]!=10||
        p.SecurityCOPY["fields"]!=150||p.SQLPool["workers_peak"]!=4||len(p.Families)!=5{
        t.Fatalf("snapshot changed counters: %+v",p)
    }
    w.lanes[privateP6Security].securityCopies.Fields=300
    if p.SecurityCOPY["fields"]!=150{t.Fatal("snapshot aliases live counters")}
    r:=C1SoRLocalResult{SourceID:"source",GenerationID:"generation",ReceiptSHA256:"receipt",
        Records:10,IngestElapsed:time.Second,IndependentlyVerified:true,CanonicalAccepted:true,Performance:p}
    b,err:=c1GenerationPerformanceJSON(r,0,2*time.Second,time.Now())
    if err!=nil{t.Fatal(err)}
    var event map[string]interface{}
    if err=json.Unmarshal(b,&event);err!=nil{t.Fatal(err)}
    if event["generation_id"]!="generation"||event["effective_records_per_second"]!=float64(5)||
        event["canonical_accepted"]!=true{t.Fatalf("invalid event: %s",b)}
    r.CanonicalAccepted=false
    if _,err=c1GenerationPerformanceJSON(r,0,2*time.Second,time.Now());err==nil{t.Fatal("unaccepted event advertised")}
    r.CanonicalAccepted=true;r.PreviouslyAccepted=true
    if _,err=c1GenerationPerformanceJSON(r,0,2*time.Second,time.Now());err==nil{t.Fatal("replayed acceptance advertised as measured")}
}

func TestC1PerformanceIncludesCommittedBaselineAndNTFS(t *testing.T){
    w:=&privateC1FiveSQL{}
    for f:=privateP6Family(0);f<privateP6FamilyCount;f++{
        w.lanes[f]=&privateC1SQLLane{family:f}
    }
    w.lanes[privateP6Other].baselineCopyRows=512
    w.lanes[privateP6Other].baselineCopyCalls=1
    w.lanes[privateP6Other].baselineCopyWall=time.Millisecond
    n:=&ntfsStageTimingCounters{FileSourceValidated:4,FileBulkValidationReused:4,Identity:time.Second}
    w.lanes[privateP6File].ntfsStages=c1NTFSStageSnapshot(n)
    p:=w.generationPerformance()
    if p.ServerBaselineCOPY["rows"]!=512||p.ServerBaselineCOPY["copy_ns"]!=1000000||
        p.NTFSStages["validation_reused"]!=4||p.NTFSStages["identity_ns"]!=1000000000{
        t.Fatalf("missing baseline or NTFS counters: %+v",p)
    }
    w.lanes[privateP6File].ntfsStages["validation_reused"]=5
    if p.NTFSStages["validation_reused"]!=4{t.Fatal("snapshot alias")}
}
