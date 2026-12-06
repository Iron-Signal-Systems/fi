// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "math"
    "reflect"
    "testing"
    "time"

    "github.com/jackc/pgx/v5/pgtype"
)

func TestUSNVolumeCopyCursorExactUnsignedValuesAndReuse(t *testing.T){
    c:=usnVolumeChangeCopyCandidate{
        sourceRecordID:71,sourceID:"source-a",scope:"volume-a",
        digest:make([]byte,32),fileName:[]byte{'X',0},
        fileID:math.MaxUint64,parentID:math.MaxUint64-1,
        fileSequence:7,parentSequence:8,usn:math.MaxUint64-2,
        minor:1,reason:0xffffffff,sourceInfo:2,securityID:3,attributes:4,
        observedAt:time.Date(2026,12,6,0,0,0,0,time.UTC),
    }
    c.payload.SourceRecordCount=2
    c.payload.RecordOrdinal=0
    c.payload.Change.FileIdentity.MethodVersion="file-v1"
    c.payload.Change.ParentIdentity.MethodVersion="parent-v1"
    other:=c
    other.sourceRecordID=72
    other.payload.RecordOrdinal=1
    other.fileID=0
    other.parentID=1
    other.usn=2
    other.fileName=[]byte{'Y',0}
    source:=&usnVolumeChangeCopySource{rows:[]usnVolumeChangeCopyRow{
        {candidate:c,journal:math.MaxUint64,start:5,next:math.MaxUint64},
        {candidate:other,journal:0,start:1,next:3},
    }}
    if _,err:=source.Values();err==nil{t.Fatal("Values before Next accepted")}
    var first *any
    var numbers [6]*pgtype.Numeric
    for i,r:=range source.rows{
        if !source.Next(){t.Fatal("missing row")}
        v,err:=source.Values()
        if err!=nil||len(v)!=len(usnVolumeChangeCopyColumns){t.Fatalf("columns: %v",err)}
        if i==0{first=&v[0]}else if &v[0]!=first{t.Fatal("row vector not reused")}
        c:=r.candidate
        want:=[]any{c.sourceRecordID,c.sourceID,c.scope,usnVolumeNumeric(r.journal),
            usnVolumeNumeric(r.start),usnVolumeNumeric(r.next),c.digest,c.payload.SourceRecordCount,
            c.payload.RecordOrdinal,c.payload.Change.FileIdentity.MethodVersion,usnVolumeNumeric(c.fileID),
            int32(c.fileSequence),c.payload.Change.ParentIdentity.MethodVersion,usnVolumeNumeric(c.parentID),
            int32(c.parentSequence),usnVolumeNumeric(c.usn),c.observedAt,int16(2),int16(c.minor),
            int64(c.reason),int64(c.sourceInfo),int64(c.securityID),int64(c.attributes),c.fileName}
        for col:=range v{
            if n,ok:=v[col].(pgtype.Numeric);ok{
                w:=want[col].(pgtype.Numeric)
                if n.Int.Cmp(w.Int)!=0||n.Exp!=w.Exp||n.Valid!=w.Valid{t.Fatalf("numeric column %d changed",col)}
            }else if !reflect.DeepEqual(v[col],want[col]){t.Fatalf("column %d changed: %v != %v",col,v[col],want[col])}
        }
        for j,col:=range []int{3,4,5,10,13,15}{
            n:=v[col].(pgtype.Numeric)
            if i==0{numbers[j]=&n}else if n.Int!=numbers[j].Int{t.Fatal("numeric scratch not reused")}
        }
    }
    if source.Next()||source.Err()!=nil{t.Fatal("unexpected trailing record")}
    if _,err:=source.Values();err==nil{t.Fatal("stale Values after EOF")}
}

func BenchmarkUSNVolumeCopyCursor(b *testing.B){
    rows:=make([]usnVolumeChangeCopyRow,8192)
    for i:=range rows{
        rows[i]=usnVolumeChangeCopyRow{candidate:usnVolumeChangeCopyCandidate{
            sourceRecordID:int64(i+1),fileID:uint64(i),parentID:math.MaxUint64,
            usn:uint64(i),sourceID:"source-a",scope:"volume-a"},journal:math.MaxUint64,next:8192}
    }
    b.ReportAllocs()
    b.ResetTimer()
    for i:=0;i<b.N;i++{
        source:=&usnVolumeChangeCopySource{rows:rows}
        for source.Next(){if _,err:=source.Values();err!=nil{b.Fatal(err)}}
    }
}
