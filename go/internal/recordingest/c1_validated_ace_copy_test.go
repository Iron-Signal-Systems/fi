// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
package recordingest

import (
    "context"
    "encoding/binary"
    "reflect"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func TestC1ValidatedACECopyMatchesOriginal(t *testing.T){
    for _,table:=range []string{"fi.security_ace","fi.sacl_ace"}{
        t.Run(table,func(t *testing.T){
            raw:=make([]byte,20+8+20+4)
            raw[0]=1
            field,control:=16,uint16(0x8004)
            if table=="fi.sacl_ace"{field,control=12,0x8010}
            binary.LittleEndian.PutUint16(raw[2:4],control)
            binary.LittleEndian.PutUint32(raw[field:field+4],20)
            raw[20]=2
            binary.LittleEndian.PutUint16(raw[22:24],32)
            binary.LittleEndian.PutUint16(raw[24:26],2)
            // Interpreted simple SID ACE followed by a raw-only unknown ACE.
            raw[28],raw[29]=0,3
            binary.LittleEndian.PutUint16(raw[30:32],20)
            binary.LittleEndian.PutUint32(raw[32:36],0x100001)
            raw[36],raw[37],raw[43]=1,1,5
            binary.LittleEndian.PutUint32(raw[44:48],32)
            raw[48],raw[49]=0xfe,1
            binary.LittleEndian.PutUint16(raw[50:52],4)
            var aces []records.ACEObservation
            var validated []byte
            if table=="fi.security_ace"{
                p,err:=records.ParseSecurityDescriptor(raw)
                if err!=nil{t.Fatal(err)}
                aces=p.DACL.ACEs
                validated,err=records.ValidateSecurityObservationRaw(p)
                if err!=nil{t.Fatal(err)}
            }else{
                p,err:=records.ParseSACLDescriptor(raw)
                if err!=nil{t.Fatal(err)}
                aces=p.ACL.ACEs
                validated,err=records.ValidateSACLObservationRaw(p)
                if err!=nil{t.Fatal(err)}
            }
            state:=newACECopyState()
            if err:=state.addValidatedACL(context.Background(),nil,table,42,aces,validated);err!=nil{t.Fatal(err)}
            got:=state.dacl.rows
            if table=="fi.sacl_ace"{got=state.sacl.rows}
            if len(got)!=2{t.Fatalf("ACE rows=%d",len(got))}
            for i,ace:=range aces{
                want,_,err:=prepareACECopyRow(42,ace)
                if err!=nil{t.Fatal(err)}
                if !reflect.DeepEqual(got[i][:],want){t.Fatalf("ACE %d changed: %v vs %v",i,got[i],want)}
            }
            if &got[0][6].([]byte)[0]!=&validated[28]{t.Fatal("ACE bytes copied instead of reused")}
            for _,bad:=range [][]byte{validated[:19],validated[:30],validated[:51]}{
                if err:=newACECopyState().addValidatedACL(context.Background(),nil,table,42,aces,bad);err==nil{
                    t.Fatal("truncated descriptor accepted")
                }
            }
            if err:=newACECopyState().addValidatedACL(context.Background(),nil,table,42,aces[:1],validated);err==nil{
                t.Fatal("ACE count mismatch accepted")
            }
        })
    }
}
