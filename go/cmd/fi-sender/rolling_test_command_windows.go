// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "crypto/rand"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "flag"
    "fmt"
    "io"
    "os"
    "os/signal"
    "path/filepath"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/certstore"
)

// Explicit manual development test. The installed source and TLS trust
// are authoritative; no endpoint, certificate or source overrides. Input
// must be a separately prepared immutable collector corpus, not active
// custody. No normal sender scheduler or retirement is called.
func runRollingCorpusTest(args []string)error{
    flags:=flag.NewFlagSet("fi-sender rolling-test",flag.ContinueOnError)
    root:=flags.String("corpus","","absolute directory containing frozen original batch pairs")
    count:=flags.Int("batches",16,"maximum original pairs in this test session")
    timeout:=flags.Duration("timeout",time.Hour,"bounded test duration")
    if err:=flags.Parse(args);err!=nil{return err}
    if flags.NArg()!=0||!filepath.IsAbs(*root)||*count<1||*count>8192||*timeout<=0||*timeout>24*time.Hour{return errors.New("rolling-test requires absolute -corpus, -batches 1..8192 and bounded timeout")}
    cfg,err:=parseSenderConfigArgs(nil)
    if err!=nil{return err}
    // Avoid taking the normal service ownership or touching native spool
    // state. Operator supplies a read-only frozen corpus outside FI custody.
    clean:=filepath.Clean(*root)
    for _,p:=range []string{cfg.SpoolDir,cfg.StageDir,cfg.CustodyRoot,cfg.USNCaptureDir}{
        if p!=""&&rollingTestOverlap(clean,p){return errors.New("rolling-test corpus overlaps configured FI custody")}
    }
    resolved,err:=filepath.EvalSymlinks(clean)
    if err!=nil{return err}
    if !strings.EqualFold(clean,resolved){return errors.New("rolling-test corpus cannot use symlinks or junctions")}
    entries,records,err:=rollingTestInventory(clean,*count)
    if err!=nil{return err}
    identity,err:=certstore.LoadLocalMachineSigningIdentity(cfg.BatchSigningCertificateSHA256)
    if err!=nil{return err}
    defer identity.Close()
    var nonce [16]byte
    if _,err=rand.Read(nonce[:]);err!=nil{return err}
    signed,err:=transportgeneration.SignBatchInventory(transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:cfg.SourceID,EnvelopeID:"rolling-test-"+hex.EncodeToString(nonce[:]),Batches:entries},identity.Certificate,identity.Signer)
    if err!=nil{return err}
    session,err:=transportgeneration.NewRollingSenderSession(signed)
    if err!=nil{return err}
    ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt)
    defer stop()
    ctx,cancel:=context.WithTimeout(ctx,*timeout)
    defer cancel()
    conn,closeTransport,err:=dialAuthenticatedSenderTransport(ctx,cfg)
    if err!=nil{return err}
    defer closeTransport()
    var acked,retries,opened uint64
    var bytesSent,recordsSent uint64
    start:=time.Now()
    fmt.Printf("FI ROLLING REAL CORPUS START source=%s batches=%d receiver=%s retirement=false\n",cfg.SourceID,len(entries),cfg.ReceiverAddress)
    err=transportgeneration.SendRollingSession(conn,conn,session,1<<30,func(e transportgeneration.BatchInventoryEntry)(io.ReadCloser,io.ReadCloser,error){
        m,err:=rollingTestOpen(filepath.Join(clean,"batch-"+e.BatchID+".manifest.json"),e.ManifestBytes)
        if err!=nil{return nil,nil,err}
        d,err:=rollingTestOpen(filepath.Join(clean,"batch-"+e.BatchID+".jsonl"),e.DataBytes)
        if err!=nil{_ = m.Close();return nil,nil,err}
        opened++
        return m,d,nil
    },func(ack transportgeneration.RollingBatchReply)error{
        acked++
        if ack.Outcome==transportgeneration.RollingReplyAlreadyRecorded{retries++}else{
            bytesSent+=ack.Entry.DataBytes
            recordsSent+=records[ack.Entry.BatchID]
        }
        fmt.Printf("FI ROLLING REAL CORPUS ACK batch=%s outcome=%s records=%d data_bytes=%d\n",ack.Entry.BatchID,ack.Outcome,records[ack.Entry.BatchID],ack.Entry.DataBytes)
        return nil
    })
    elapsed:=time.Since(start)
    fmt.Printf("FI ROLLING REAL CORPUS RESULT acked=%d retries=%d opened=%d new_records=%d new_bytes=%d elapsed=%s new_records_per_second=%.0f complete=%t retirement=false\n",acked,retries,opened,recordsSent,bytesSent,elapsed,float64(recordsSent)/elapsed.Seconds(),err==nil)
    return err
}
func rollingTestOverlap(a,b string)bool{
    a=strings.ToLower(filepath.Clean(a))
    b=strings.ToLower(filepath.Clean(b))
    sep:=string(os.PathSeparator)
    return a==b||strings.HasPrefix(a,strings.TrimRight(b,sep)+sep)||strings.HasPrefix(b,strings.TrimRight(a,sep)+sep)
}
func rollingTestOpen(path string,size uint64)(*os.File,error){
    st,err:=os.Lstat(path)
    if err!=nil{return nil,err}
    if !st.Mode().IsRegular()||st.Size()<1||uint64(st.Size())!=size{return nil,errors.New("rolling-test original size or type changed")}
    f,err:=os.Open(path)
    if err!=nil{return nil,err}
    got,err:=f.Stat()
    if err!=nil||!os.SameFile(st,got){_ = f.Close();return nil,errors.New("rolling-test original identity changed")}
    return f,nil
}
func rollingTestInventory(root string,limit int)([]transportgeneration.BatchInventoryEntry,map[string]uint64,error){
    objects,err:=os.ReadDir(root)
    if err!=nil{return nil,nil,err}
    entries:=make([]transportgeneration.BatchInventoryEntry,0,limit)
    records:=make(map[string]uint64)
    var total uint64
    for _,object:=range objects{
        name:=object.Name()
        if !strings.HasPrefix(name,"batch-")||!strings.HasSuffix(name,".manifest.json"){continue}
        st,err:=os.Lstat(filepath.Join(root,name))
        if err!=nil{return nil,nil,err}
        if !st.Mode().IsRegular()||st.Size()<1||st.Size()>1<<20{return nil,nil,errors.New("rolling-test unsafe manifest")}
        f,err:=rollingTestOpen(filepath.Join(root,name),uint64(st.Size()))
        if err!=nil{return nil,nil,err}
        raw,readErr:=io.ReadAll(io.LimitReader(f,1<<20+1))
        if err=errors.Join(readErr,f.Close());err!=nil{return nil,nil,err}
        if len(raw)!=int(st.Size()){return nil,nil,errors.New("rolling-test manifest changed")}
        var m spool.Manifest
        if err=json.Unmarshal(raw,&m);err!=nil{return nil,nil,err}
        if m.Version!=spool.ManifestVersion||m.BatchID==""||strings.ContainsAny(m.BatchID,"/\\:")||name!="batch-"+m.BatchID+".manifest.json"||m.DataFile!="batch-"+m.BatchID+".jsonl"||m.DataBytes<1||m.RecordCount<1{return nil,nil,errors.New("rolling-test invalid manifest identity or counts")}
        if uint64(m.DataBytes)>512<<20{return nil,nil,fmt.Errorf("rolling-test batch %s exceeds receiver 512m initial cap",m.BatchID)}
        d,err:=rollingTestOpen(filepath.Join(root,m.DataFile),uint64(m.DataBytes))
        if err!=nil{return nil,nil,err}
        if err=d.Close();err!=nil{return nil,nil,err}
        // Producer manifest already provides original data hash; streaming
        // transport verifies it against the actual bytes before completion.
        n:=uint64(m.DataBytes)+uint64(len(raw))
        if n>75<<30-total{break}
        h:=sha256.Sum256(raw)
        entries=append(entries,transportgeneration.BatchInventoryEntry{BatchID:m.BatchID,DataBytes:uint64(m.DataBytes),DataSHA256:m.DataSHA256,ManifestBytes:uint64(len(raw)),ManifestSHA256:hex.EncodeToString(h[:])})
        records[m.BatchID]=uint64(m.RecordCount)
        total+=n
        if len(entries)==limit{break}
    }
    if len(entries)==0{return nil,nil,errors.New("rolling-test no complete frozen collector pairs")}
    return entries,records,nil
}
