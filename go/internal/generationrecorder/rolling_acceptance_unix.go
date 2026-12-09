//go:build !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package generationrecorder

import(
    "bytes"
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "io"
    "os"
    "path/filepath"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
)

// RollingAcceptanceHandoff is published only by the trusted SoR
// publisher after exact committed SQL readback. The separate shared
// handoff root is trusted, not accessible to senders. Receiver retains
// a tiny immutable acceptance copy for future retries after retirement.
type RollingAcceptanceHandoff struct{
    Ready RollingReadyEntry `json:"ready"`
    SQLBatchID int64 `json:"sql_batch_id"`
    ProofSHA256 string `json:"proof_sha256"`
}
func(a RollingAcceptanceHandoff)validate()error{
    if a.SQLBatchID<1{return errors.New("rolling acceptance: missing SQL identity")}
    if err:=validateRecorderSHA256("B proof",a.ProofSHA256);err!=nil{return err}
    if a.ProofSHA256==strings.Repeat("0",64){return errors.New("rolling acceptance: empty B proof")}
    raw,err:=marshalRollingRecorded(a.Ready.Receipt);if err!=nil{return err}
    h:=sha256.Sum256(raw)
    if hex.EncodeToString(h[:])!=a.Ready.ReceiptSHA256{return errors.New("rolling acceptance: receipt digest differs")}
    return nil
}
func(a RollingAcceptanceHandoff)name()string{
    r:=a.Ready.Receipt.Original
    return rollingRecordedName(r.SourceID,r.Entry.BatchID)
}
const rollingAcceptanceMax=64<<10
func checkRollingAcceptanceRoot(root string,shared bool)error{
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return errors.New("rolling acceptance: unsafe root")}
    actual,err:=filepath.EvalSymlinks(root);if err!=nil{return err}
    if actual!=root{return errors.New("rolling acceptance: symlink root")}
    st,err:=os.Lstat(root);if err!=nil{return err}
    // Shared queue requires explicitly provisioned setgid group access;
    // only SoR publisher and receiver are trusted members.
    if !st.IsDir()||!(st.Mode().Perm()==0700||(shared&&st.Mode().Perm()==0770&&st.Mode()&os.ModeSetgid!=0)){
        return errors.New("rolling acceptance: invalid root permissions")}
    return nil
}
func readRollingAcceptance(root,name string)(RollingAcceptanceHandoff,error){
    var a RollingAcceptanceHandoff
    if !validRollingReadyName(name){return a,errors.New("rolling acceptance: invalid name")}
    path:=filepath.Join(root,name)
    st,err:=os.Lstat(path);if err!=nil{return a,err}
    if !st.Mode().IsRegular()||st.Mode().Perm()!=0440||st.Size()<1||st.Size()>rollingAcceptanceMax{return a,errors.New("rolling acceptance: unsafe marker")}
    f,err:=os.Open(path);if err!=nil{return a,err};defer f.Close()
    opened,err:=f.Stat();if err!=nil||!os.SameFile(st,opened){return a,errors.New("rolling acceptance: marker changed")}
    raw,err:=io.ReadAll(io.LimitReader(f,rollingAcceptanceMax+1));if err!=nil{return a,err}
    if int64(len(raw))!=st.Size(){return a,errors.New("rolling acceptance: size changed")}
    if err=json.Unmarshal(raw,&a);err!=nil{return a,err}
    canonical,err:=json.Marshal(a);if err!=nil{return a,err}
    if !bytes.Equal(raw,canonical)||a.name()!=name{return a,errors.New("rolling acceptance: noncanonical or wrong marker")}
    return a,a.validate()
}
func publishRollingAcceptance(root string,a RollingAcceptanceHandoff)error{
    if err:=a.validate();err!=nil{return err}
    raw,err:=json.Marshal(a);if err!=nil{return err}
    if len(raw)>rollingAcceptanceMax{return errors.New("rolling acceptance: marker too large")}
    f,err:=os.CreateTemp(root,".pending-");if err!=nil{return err}
    defer os.Remove(f.Name())
    n,err:=f.Write(raw);if err==nil&&n!=len(raw){err=io.ErrShortWrite}
    if err==nil{err=f.Chmod(0440)}
    if err==nil{err=f.Sync()}
    if err=errors.Join(err,f.Close());err!=nil{return err}
    if err=os.Link(f.Name(),filepath.Join(root,a.name()));err!=nil{
        if !errors.Is(err,os.ErrExist){return err}
        old,e:=readRollingAcceptance(root,a.name())
        if e!=nil||old!=a{return errors.Join(e,errors.New("rolling acceptance: immutable marker conflict"))}
    }
    if err=os.Remove(f.Name());err!=nil{return err}
    return syncReceiverVerifiedDirectory(root)
}
func ValidateRollingAcceptanceRoot(root string)error{return checkRollingAcceptanceRoot(root,true)}
func PublishRollingAcceptance(root string,a RollingAcceptanceHandoff)error{
    if err:=checkRollingAcceptanceRoot(root,true);err!=nil{return err}
    return publishRollingAcceptance(root,a)
}

func(c *RollingBatchCoordinator)acceptedRoot()(string,error){
    dir:=filepath.Join(c.queue.ledger.root,"accepted-v1")
    if err:=os.Mkdir(dir,0700);err!=nil&&!errors.Is(err,os.ErrExist){return "",err}
    if err:=checkRollingAcceptanceRoot(dir,false);err!=nil{return "",err}
    if err:=syncReceiverVerifiedDirectory(c.queue.ledger.root);err!=nil{return "",err}
    return dir,nil
}

// Retry authority is the receiver-owned persistent copy of the trusted
// publisher marker, not READY absence or ordinary recorded receipt.
func(c *RollingBatchCoordinator)LookupRetiredAcceptance(_ context.Context,r RollingRecordedReceipt,digest string)(bool,error){
    if c==nil{return false,errors.New("rolling acceptance: missing coordinator")}
    dir:=filepath.Join(c.queue.ledger.root,"accepted-v1")
    if err:=checkRollingAcceptanceRoot(dir,false);errors.Is(err,os.ErrNotExist){return false,nil}else if err!=nil{return false,err}
    a,err:=readRollingAcceptance(dir,rollingRecordedName(r.Original.SourceID,r.Original.Entry.BatchID))
    if errors.Is(err,os.ErrNotExist){return false,nil};if err!=nil{return false,err}
    if a.Ready.Receipt!=r||a.Ready.ReceiptSHA256!=digest{return false,errors.New("rolling acceptance: retired retry conflict")}
    return true,nil
}
func(c *RollingBatchCoordinator)ReclaimAccepted(ctx context.Context,root string,max int)(int,error){
    if c==nil||ctx==nil||max<1||max>65536{return 0,errors.New("rolling acceptance: invalid reclaim pass")}
    if err:=checkRollingAcceptanceRoot(root,true);err!=nil{return 0,err}
    // Separate roots, including nested paths, are mandatory.
    for _,p:=range []string{c.custodyRoot,c.queue.ledger.root}{
        if root==p||strings.HasPrefix(root,p+string(os.PathSeparator))||strings.HasPrefix(p,root+string(os.PathSeparator)){return 0,errors.New("rolling acceptance: overlapping roots")}
    }
    d,err:=os.Open(root);if err!=nil{return 0,err};defer d.Close()
    entries,err:=d.ReadDir(max);if err!=nil&&!errors.Is(err,io.EOF){return 0,err}
    n:=0
    for _,entry:=range entries{
        if strings.HasPrefix(entry.Name(),".pending-"){continue}
        if err=ctx.Err();err!=nil{return n,err}
        a,err:=readRollingAcceptance(root,entry.Name());if err!=nil{return n,err}
        r:=a.Ready.Receipt.Original
        acquired,err:=c.tryBatchOwnership(ctx,r.SourceID,r.Entry.BatchID,func()error{
            actual,err:=readRollingAcceptance(root,a.name());if err!=nil{return err}
            if actual!=a{return errors.New("rolling acceptance: handoff changed")}
            recorded,raw,err:=c.queue.ledger.read(r.SourceID,r.Entry.BatchID);if err!=nil{return err}
            h:=sha256.Sum256(raw)
            if recorded!=a.Ready.Receipt||hex.EncodeToString(h[:])!=a.Ready.ReceiptSHA256{return errors.New("rolling acceptance: ledger mismatch")}
            ready,err:=c.queue.Read(a.name())
            if err==nil&&ready!=a.Ready{return errors.New("rolling acceptance: READY mismatch")}
            if err!=nil&&!errors.Is(err,os.ErrNotExist){return err}
            local,err:=c.acceptedRoot();if err!=nil{return err}
            // Sync persistent retry authority BEFORE unlinking READY.
            if err=publishRollingAcceptance(local,a);err!=nil{return err}
            if err=os.Remove(filepath.Join(c.queue.dir,a.name()));err!=nil&&!errors.Is(err,os.ErrNotExist){return err}
            if err=syncReceiverVerifiedDirectory(c.queue.dir);err!=nil{return err}
            if err=transportgeneration.RetireAcceptedRollingOriginal(c.custodyRoot,r);err!=nil{return err}
            // Last step: remove transient handoff only after custody sync.
            if err=os.Remove(filepath.Join(root,a.name()));err!=nil{return err}
            return syncReceiverVerifiedDirectory(root)
        })
        if err!=nil{return n,err}
        if acquired{n++}
    }
    return n,nil
}
