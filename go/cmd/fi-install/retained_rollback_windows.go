// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import (
    "bufio"
    "errors"
    "fmt"
    "io"
    "io/fs"
    "os"
    "path/filepath"
    "strings"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
    "golang.org/x/sys/windows"
)


// isFailedFIv1CustodyOnlyRoots recognizes only the precise surviving FI
// directories left when state/install were already retired by replacement.
// The helper's standalone audit directory may also survive; it is evidence,
// not a reason to treat the host as clean or skip an explicit REPLACE.
func isFailedFIv1CustodyOnlyRoots(entries []os.DirEntry) bool {
    if len(entries)<1 || len(entries)>2 {return false}
    custody,audit:=false,false
    for _,entry:=range entries {
        if !entry.IsDir() {return false}
        switch strings.ToLower(entry.Name()) {
        case "custody":
            if custody {return false}; custody=true
        case "privileged-access":
            if audit {return false}; audit=true
        default: return false
        }
    }
    return custody && (len(entries)==1 || audit)
}

// A failed installation can leave any subset of these FI-owned trees.
 // An install-only diagnostic tree is not active FI state.
 func isKnownFIResidualRoots(entries []os.DirEntry)bool{
  if len(entries)==0{return false}
  active:=false
  for _,e:=range entries{
   if !e.IsDir(){return false}
   switch strings.ToLower(e.Name()){
   case "custody","state","privileged-access":active=true
   case "install","config":
   default:return false
   }
  }
  return active
 }
 // inspectFailedFIOnlyRollbackEvidence is an inventory, not cleanup authority.
// The failed Approval 2 transaction can leave original FI custody and Windows
// Security evidence behind after deleting its config, binaries and services.
// Never classify those retained bytes as a clean host, and never discard them
// just to allow a new first-release test.
func inspectFailedFIOnlyRollbackEvidence(dataRoot string) (int, error) {
    if !filepath.IsAbs(dataRoot) {
        return 0, errors.New("FI rollback evidence root must be absolute")
    }
    if err := noReparseAncestors(dataRoot); err != nil {
        return 0, err
    }
    entries, err := os.ReadDir(dataRoot)
    if err != nil {
        return 0, err
    }
    // Exactly two owned layouts are accepted: retained custody alone
    // (an interrupted REPLACE) or custody/install/state (failed Approval 2).
    // The dedicated FIUSNReader audit directory is an optional fourth
    // FI-owned tree introduced by the v1 privileged SACL audit repair.
    // No other subset, arbitrary entry, or reparse point is authorized.
    expected := map[string]bool{
        "custody":false, "install":false, "state":false,
        "privileged-access":false,
    }
    if len(entries)<1 || len(entries)>len(expected){
        return 0,fmt.Errorf("retained FI rollback root has %d top-level entries; only custody or custody/install/state allowed, optionally with privileged-access; nothing archived",len(entries))
    }
    for _,entry:=range entries{
        key:=strings.ToLower(entry.Name())
        if _,ok:=expected[key];!ok||!entry.IsDir(){
            return 0,fmt.Errorf("unrecognized FI rollback entry %q; no automatic archival",entry.Name())
        }
        expected[key]=true
    }
    if !isKnownFIResidualRoots(entries){
        return 0,errors.New("FI retained evidence contains no recognized active FI tree")
    }
    count := 0
    err = filepath.WalkDir(dataRoot, func(path string, entry fs.DirEntry, walkErr error) error {
        if walkErr != nil {
            return walkErr
        }
        count++
        if count > 100000 {
            return errors.New("FI rollback retained-evidence inventory exceeded 100000 entries; fail closed")
        }
        info, err := os.Lstat(path)
        if err != nil {
            return err
        }
        if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
            return fmt.Errorf("FI rollback contains unsupported filesystem entry %q", path)
        }
        pointer, err := windows.UTF16PtrFromString(path)
        if err != nil {
            return err
        }
        attributes, err := windows.GetFileAttributes(pointer)
        if err != nil {
            return fmt.Errorf("inspect FI rollback NTFS entry %q: %w", path, err)
        }
        if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return fmt.Errorf("FI rollback includes reparse point %q; archival blocked", path)
        }
        return nil
    })
    if err != nil {
        return 0, err
    }
    return count, nil
}

// retireFailedFIOnlyRollbackEvidence is the one operator-approved path for
// FI development remnants that have no installed fi.conf and no SCM services.
// It atomically moves the entire original FI root on the SAME NTFS volume;
// source-capture evidence and installer logs remain intact, not recursively
// deleted, overwritten, or accepted as current source custody.
func retireFailedFIOnlyRollbackEvidence(
    dataRoot, programRoot, newConfig string,
    reader io.Reader, writer io.Writer, retained ...*string,
) (string, bool, error) {
    if !filepath.IsAbs(programRoot) || !filepath.IsAbs(dataRoot) {
        return "",false,errors.New("FI replacement roots must be absolute")
    }
    if err:=preflightOwnedFIServices(programRoot);err!=nil{return "",false,err}
    exe,err:=os.Executable();if err!=nil{return "",false,err}
    if nestedFIPath(programRoot,exe){return "",false,errors.New("FI replacement installer cannot run from installed FI program tree")}
    _, selected, err := readProposedWriteoverConfig(newConfig)
    if err != nil {return "",false,fmt.Errorf("validate fresh FI config: %w",err)}
    if err:=usn.VerifyVolumeSourceStorageIsolation(selected);err!=nil{return "",false,err}
    if err:=install.ValidateGovernedRootsForInstall(selected.GovernedRoots);err!=nil{return "",false,err}
    dirs,err:=writeoverOwnedTrees(dataRoot,programRoot,selected,selected.GovernedRoots)
    if err!=nil{return "",false,err}
    for _,p:=range dirs{if nestedFIPath(p,newConfig){return "",false,fmt.Errorf("new FI config lies inside replacement root %s",p)}}
    dirs,err=existingFIArchiveRoots(dirs);if err!=nil{return "",false,err}
    // Only known FI top-level remnants are accepted. No child walk is needed
    // to rename an entire directory on the same volume; no child is followed
    // or removed. Preserve any legacy SACL journal under its original root.
    if entries,err:=os.ReadDir(dataRoot);err==nil{
        for _,entry:=range entries{
            switch strings.ToLower(entry.Name()){
            case "custody","state","privileged-access","install","config":
                if !entry.IsDir(){return "",false,fmt.Errorf("unexpected FI residual file %s",entry.Name())}
            default:return "",false,fmt.Errorf("unrecognized FI residual entry %s",entry.Name())
            }
        }
        if _,err:=os.Lstat(filepath.Join(dataRoot,"state"));err==nil{
            if err:=install.RecoverPendingWindowsSACLTransactions();err!=nil{return "",false,err}
        }else if !errors.Is(err,os.ErrNotExist){return "",false,err}
    }else if !errors.Is(err,os.ErrNotExist){return "",false,err}
    release:=install.Discover().Package
    if !release.ManifestValid||!release.PayloadHashesMatch||!release.InstallerAuthenticodeTrusted||
       !release.InstallerAuthenticodeSignerAuthorized||!release.AuthenticodeFilesTrusted||
       !release.AuthenticodeSignersAuthorized||!release.AuthenticodeSignerIdentitiesComplete{
        return "",false,fmt.Errorf("signed FI replacement package invalid: %s",release.Error)
    }
    fmt.Fprintln(writer,"FI FRESH REPLACEMENT: incomplete prior installation; retire existing FI services and archive present FI-owned roots.")
    for _,p:=range dirs{fmt.Fprintf(writer,"ARCHIVE FI-OWNED: %s\n",p)}
    fmt.Fprintln(writer,"AD, PKI and governed files are preserved. No old FI state is imported.")
    fmt.Fprintln(writer,"Type REPLACE to authorize FI-only replacement, or anything else to abort:")
    fmt.Fprint(writer,"> ")
    if reader==nil{return "",false,errors.New("FI replacement consent missing")}
    scan:=bufio.NewScanner(reader)
    if !scan.Scan()||!fiReplacementConfirmed(scan.Text()){return "",false,errors.New("FI replacement not approved; original state unchanged")}
    if err:=retireOwnedFIServices(programRoot);err!=nil{return "",false,err}
    if err:=verifyNoFIRuntimeProcesses();err!=nil{return "",false,err}
    if len(dirs)>0{
        archives,err:=archiveFIOnlyTrees(dirs);if err!=nil{return "",false,err}
        if err:=verifyFreshFIArchiveBoundary(dirs,archives);err!=nil{return "",false,err}
        if err:=captureRetainedInventory("",archives,retained);err!=nil{return "",false,err}
        for _,a:=range archives{fmt.Fprintf(writer,"PRESERVED FI TREE: %s -> %s\n",a.From,a.To)}
    }
    if err:=verifyRetiredFIServices();err!=nil{return "",false,err}
    fmt.Fprintln(writer,"FI replacement complete; starting fresh installation.")
    return newConfig,true,nil
}
