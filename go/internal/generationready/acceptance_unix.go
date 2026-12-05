// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build linux || freebsd

package generationready

import (
    "bytes"
    "encoding/hex"
    "encoding/json"
    "errors"
    "io"
    "os"
    "path/filepath"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
)

// Acceptance is a transient exact C1-to-receiver handoff. Only the trusted
// C1 READY consumer publishes it after durable independent B acceptance.
type Acceptance struct {
    SourceID string
    GenerationID string
    ReceiptSHA256 string
}

const acceptedDirectory = ".fi-accepted-v1"

func (a Acceptance) Name() (string,error) {
    if err:=validateReadySourceID(a.SourceID);err!=nil{return "",err}
    if a.SourceID==acceptedDirectory||a.GenerationID==""||len(a.GenerationID)>512||strings.ContainsAny(a.GenerationID,"/\\\x00"){return "",errors.New("FI acceptance generation identity invalid")}
    h,err:=hex.DecodeString(a.ReceiptSHA256)
    if err!=nil||len(h)!=32||hex.EncodeToString(h)!=a.ReceiptSHA256{return "",errors.New("FI acceptance receipt SHA256 invalid")}
    return generationrecorder.RecordedReceiptObjectName(a.SourceID,a.GenerationID),nil
}

func acceptanceRoot(root string,create bool)(string,error){
    if err:=validateRoot(root);err!=nil{return "",err}
    dir:=filepath.Join(root,acceptedDirectory)
    if create {
        if err:=os.Mkdir(dir,0700);err!=nil&&!errors.Is(err,os.ErrExist){return "",err}
    }
    if err:=validateSourceReadyRoot(dir);err!=nil{return "",err}
    if create {if err:=syncDirectory(root);err!=nil{return "",err}}
    return dir,nil
}

// PublishAcceptance is atomic, idempotent and never overwrites a conflict.
func PublishAcceptance(root string,a Acceptance)error{
    name,err:=a.Name();if err!=nil{return err}
    dir,err:=acceptanceRoot(root,true);if err!=nil{return err}
    raw,err:=json.Marshal(a);if err!=nil{return err}
    f,err:=os.CreateTemp(dir,".pending-");if err!=nil{return err}
    defer os.Remove(f.Name())
    _,werr:=f.Write(raw)
    err=errors.Join(werr,f.Sync(),f.Close());if err!=nil{return err}
    dest:=filepath.Join(dir,name)
    if err=os.Link(f.Name(),dest);err!=nil{
        if !errors.Is(err,os.ErrExist){return err}
        existing,e:=readAcceptance(dir,name)
        if e!=nil||existing!=a{return errors.Join(e,errors.New("FI acceptance conflicting completion"))}
    }
    if err=os.Remove(f.Name());err!=nil{return err}
    return syncDirectory(dir)
}

func readAcceptance(dir,name string)(Acceptance,error){
    var a Acceptance
    if err:=validateReceiptName(name);err!=nil{return a,err}
    path:=filepath.Join(dir,name)
    st,err:=os.Lstat(path);if err!=nil{return a,err}
    if !st.Mode().IsRegular()||st.Mode().Perm()!=0600||st.Size()<=0||st.Size()>4096{return a,errors.New("FI acceptance unsafe marker")}
    f,err:=os.Open(path);if err!=nil{return a,err}
    defer f.Close()
    opened,err:=f.Stat();if err!=nil||!os.SameFile(st,opened){return a,errors.New("FI acceptance marker identity changed")}
    raw,err:=io.ReadAll(io.LimitReader(f,4097));if err!=nil{return a,err}
    dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
    if err=dec.Decode(&a);err!=nil{return a,err}
    if dec.Decode(new(any))!=io.EOF{return a,errors.New("FI acceptance unexpected trailing data")}
    expected,err:=a.Name();if err!=nil||expected!=name{return a,errors.Join(err,errors.New("FI acceptance marker identity mismatch"))}
    return a,nil
}

func ReadAcceptances(root string)([]Acceptance,error){
    dir,err:=acceptanceRoot(root,false)
    if errors.Is(err,os.ErrNotExist){return nil,nil};if err!=nil{return nil,err}
    entries,err:=os.ReadDir(dir);if err!=nil{return nil,err}
    var out []Acceptance
    for _,entry:=range entries{
        if strings.HasPrefix(entry.Name(),".pending-"){continue}
        a,err:=readAcceptance(dir,entry.Name());if err!=nil{return nil,err}
        out=append(out,a)
    }
    return out,nil
}

func RemoveAcceptance(root string,a Acceptance)error{
    name,err:=a.Name();if err!=nil{return err}
    dir,err:=acceptanceRoot(root,false);if err!=nil{return err}
    actual,err:=readAcceptance(dir,name)
    if err!=nil||actual!=a{return errors.Join(err,errors.New("FI acceptance retirement mismatch"))}
    if err=os.Remove(filepath.Join(dir,name));err!=nil{return err}
    return syncDirectory(dir)
}
