// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package generationrecorder

import "testing"

func TestReceiverUSNKindScannerBoundedHeaderAndChunking(t *testing.T){
    line:=func(kind string,payload string)string{
        return "{\"version\":\"fi-spool-record/0.1\",\"record_kind\":\""+kind+"\",\"scope_id\":\"scope\",\"payload\":"+payload+"}\n"
    }
    data:=line("ServerBaselineObservation",`{"note":"USNSelectiveObservation"}`)+
        line("USNVolumeHeader","{}")+line("USNVolumeChange","{}")+
        line("USNSelectiveObservation","{}")
    for _,chunk:=range []int{1,17,128,4096}{
        var scanner receiverUSNKindScanner
        for i:=0;i<len(data);i+=chunk{
            end:=i+chunk;if end>len(data){end=len(data)}
            n,err:=scanner.Write([]byte(data[i:end]))
            if err!=nil||n!=end-i{t.Fatal("short inventory write")}
        }
        got:=scanner.finish()
        if !got.Valid()||got.Records!=4||got.Bytes!=uint64(len(data))||
            got.Flags!=receiverUSNKindKnown|ReceiverUSNKindRaw|ReceiverUSNKindSelective{
            t.Fatalf("chunk %d incorrect inventory: %+v",chunk,got)
        }
    }
    var onlyOther receiverUSNKindScanner
    _,_=onlyOther.Write([]byte(line("ServerBaselineObservation",`{"note":"USNSelectiveObservation"}`)))
    if got:=onlyOther.finish();got.Flags!=receiverUSNKindKnown{t.Fatalf("payload text misclassified: %+v",got)}
    for _,unknown:=range []string{line("FutureRecordKind","{}"),"{\"record_kind\":\"USNSelectiveObservation\"}\n",line("FileObservation","{}")[:20]}{
        var scanner receiverUSNKindScanner
        _,_=scanner.Write([]byte(unknown))
        if scanner.finish().Flags&ReceiverUSNKindUnknown==0{t.Fatal("unknown/incomplete header treated as definitive")}
    }
}
