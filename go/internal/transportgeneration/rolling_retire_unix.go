//go:build !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package transportgeneration

import (
    "bytes"
    "encoding/json"
    "errors"
    "os"
    "path/filepath"
)

// RetireAcceptedRollingOriginal is receiver-only. Caller must have
// confirmed exact durable B acceptance, synced removal of READY, and
// hold the same stable batch ownership used by authenticated retries.
// No payload reread. Shared inventory proof is NOT removed here.
func RetireAcceptedRollingOriginal(root string,want RollingOriginalReceipt)error{
    if want.Version!=rollingCustodyVersion{return errors.New("rolling retirement: wrong receipt version")}
    if _,err:=(BatchInventory{Version:BatchInventoryVersion,SourceID:want.SourceID,EnvelopeID:"retire",Batches:[]BatchInventoryEntry{want.Entry}}).SignatureInput();err!=nil{return err}
    if err:=validateSHA256("inventory proof",want.ProofSHA256);err!=nil{return err}
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return errors.New("rolling retirement: unsafe root")}
    resolved,err:=filepath.EvalSymlinks(root);if err!=nil{return err}
    if resolved!=root{return errors.New("rolling retirement: symlink root")}
    st,err:=os.Lstat(root);if err!=nil{return err}
    shared:=st.Mode().Perm()==0750&&st.Mode()&os.ModeSetgid!=0
    if !st.IsDir()||(!shared&&st.Mode().Perm()!=0700){return errors.New("rolling retirement: unsafe root mode")}
    mode:=os.FileMode(0400);if shared{mode=0440}
    name:=rollingBatchObjectName(want.SourceID,want.Entry.BatchID)
    original,retiring:=filepath.Join(root,name),filepath.Join(root,".retiring-"+name)
    checkDir:=func(path string)(bool,error){
        st,err:=os.Lstat(path)
        if errors.Is(err,os.ErrNotExist){return false,nil};if err!=nil{return false,err}
        if !st.IsDir()||(!shared&&st.Mode().Perm()!=0700)||(shared&&(st.Mode().Perm()!=0750||st.Mode()&os.ModeSetgid==0)){return false,errors.New("rolling retirement: unsafe batch directory")}
        return true,nil
    }
    checkFiles:=func(dir string,complete bool)error{
        entries,err:=os.ReadDir(dir);if err!=nil{return err}
        if complete&&len(entries)!=3{return errors.New("rolling retirement: incomplete original")}
        for _,entry:=range entries{
            path:=filepath.Join(dir,entry.Name())
            st,err:=os.Lstat(path);if err!=nil{return err}
            if !st.Mode().IsRegular()||st.Mode().Perm()!=mode{return errors.New("rolling retirement: unsafe artifact")}
            switch entry.Name(){
            case "data.jsonl":
                if uint64(st.Size())!=want.Entry.DataBytes{return errors.New("rolling retirement: data size differs")}
            case "manifest.json":
                if uint64(st.Size())!=want.Entry.ManifestBytes{return errors.New("rolling retirement: manifest size differs")}
            case "original.json":
                raw,err:=rollingReadSmall(path,rollingCustodyReceiptMax,mode);if err!=nil{return err}
                expected,err:=json.Marshal(want);if err!=nil{return err}
                if !bytes.Equal(raw,expected){return errors.New("rolling retirement: original identity differs")}
            default:return errors.New("rolling retirement: unexpected artifact")}
        }
        return nil
    }
    live,err:=checkDir(original);if err!=nil{return err}
    pending,err:=checkDir(retiring);if err!=nil{return err}
    if live&&pending{return errors.New("rolling retirement: conflicting live and retiring directories")}
    if live{
        if err=checkFiles(original,true);err!=nil{return err}
        if err=os.Rename(original,retiring);err!=nil{return err}
        if err=syncGenerationCustodyDirectory(root);err!=nil{return err}
        pending=true
    }
    if pending{
        if err=checkFiles(retiring,false);err!=nil{return err}
        // Fixed files only, receipt last. Never recursively delete
        // unknown directories, symlinks or unreviewed artifacts.
        for _,name:=range []string{"data.jsonl","manifest.json","original.json"}{
            if err=os.Remove(filepath.Join(retiring,name));err!=nil&&!errors.Is(err,os.ErrNotExist){return err}
        }
        if err=syncGenerationCustodyDirectory(retiring);err!=nil{return err}
        if err=os.Remove(retiring);err!=nil{return err}
    }
    return syncGenerationCustodyDirectory(root)
}
