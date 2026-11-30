// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import (
    "bufio"
    "crypto/rand"
    "encoding/hex"
    "errors"
    "fmt"
    "io"
    "io/fs"
    "os"
    "path/filepath"
    "strings"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
    "golang.org/x/sys/windows"
    "golang.org/x/sys/windows/svc/mgr"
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
    completeFailedInstall:=expected["custody"] && expected["install"] && expected["state"] &&
        (len(entries)==3 || (len(entries)==4 && expected["privileged-access"]))
    if !completeFailedInstall && !isFailedFIv1CustodyOnlyRoots(entries){
        return 0,errors.New("FI retained evidence must contain only custody or exactly custody/install/state, optionally with privileged-access")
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
    reader io.Reader, writer io.Writer,
) (string, bool, error) {
    if !filepath.IsAbs(programRoot) {
        return "", false, errors.New("FI program path must be absolute")
    }
    if _, err := os.Lstat(programRoot); err == nil {
        return "", false, errors.New("FI program directory exists but prior fi.conf is absent; rollback evidence archival forbidden")
    } else if !errors.Is(err, os.ErrNotExist) {
        return "", false, err
    }
    manager, err := mgr.Connect()
    if err != nil {
        return "", false, err
    }
    for _, name := range overwriteServices {
        service, openErr := manager.OpenService(name)
        if openErr == nil {
            service.Close()
            manager.Disconnect()
            return "", false, fmt.Errorf("FI service %s still exists; cannot archive rolled-back install", name)
        }
        if !errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
            manager.Disconnect()
            return "", false, fmt.Errorf("inspect FI service %s: %w", name, openErr)
        }
    }
    if err := manager.Disconnect(); err != nil {
        return "", false, err
    }
    // An interrupted v1 replacement can leave detached baseline workers
    // alive even when all SCM registrations have been retired. Do not
    // archive or reuse their source directory while those processes exist.
    if err := verifyNoFIRuntimeProcesses(); err != nil {
        return "", false, err
    }
    if nestedFIPath(dataRoot, newConfig) {
        return "", false, errors.New("new FI configuration cannot be within the retained rollback tree")
    }
    _, selected, err := readInstalledWriteoverConfig(newConfig)
    if err != nil {
        return "", false, fmt.Errorf("validate fresh FI v1 config: %w", err)
    }
    if err := usn.VerifyVolumeSourceStorageIsolation(selected); err != nil {
        return "", false, fmt.Errorf("fresh FI v1 source storage isolation: %w", err)
    }
    if err := install.ValidateGovernedRootsForInstall(selected.GovernedRoots); err != nil {
        return "", false, err
    }
    count, err := inspectFailedFIOnlyRollbackEvidence(dataRoot)
    if err != nil {
        return "", false, err
    }
    // The original SACL transaction journal lives under FI/state. An
    // interrupted authorized REPLACE may already have removed that directory
    // before failing on a protected custody child. Preserve the complete
    // surviving custody tree, but do not claim SACL rollback or silently make
    // ordinary installer startup permissive. Only this explicitly inventoried
    // custody-only recovery can proceed without the absent FI/state journal.
    entries,err:=os.ReadDir(dataRoot)
    if err!=nil{return "",false,fmt.Errorf("inspect retained FI recovery root: %w",err)}
    custodyOnly:=isFailedFIv1CustodyOnlyRoots(entries)
    if !custodyOnly{
        if err:=install.RecoverPendingWindowsSACLTransactions();err!=nil{
            return "",false,fmt.Errorf("pending Windows SACL journal prevents archival: %w",err)
        }
    }
    release := install.Discover().Package
    if !release.ManifestValid || !release.PayloadHashesMatch ||
        !release.InstallerAuthenticodeTrusted ||
        !release.InstallerAuthenticodeSignerAuthorized ||
        !release.AuthenticodeFilesTrusted ||
        !release.AuthenticodeSignersAuthorized ||
        !release.AuthenticodeSignerIdentitiesComplete {
        return "", false, fmt.Errorf("signed FI development replacement package invalid: %s", release.Error)
    }
    var nonce [12]byte
    if _, err := rand.Read(nonce[:]); err != nil {
        return "", false, err
    }
    target := filepath.Join(filepath.Dir(dataRoot),
        "FI-retained-"+time.Now().UTC().Format("20060102T150405Z")+"-"+hex.EncodeToString(nonce[:]))
    if _, err := os.Lstat(target); err == nil {
        return "", false, fmt.Errorf("FI evidence archive already exists: %s", target)
    } else if !errors.Is(err, os.ErrNotExist) {
        return "", false, err
    }
    if custodyOnly {
        fmt.Fprintln(writer,"FI INTERRUPTED REPLACE: original FI/state and SACL rollback journal directory already absent; no original rollback journal is inferred or restored.")
    }
    fmt.Fprintf(writer, "FI FAILED-INSTALL EVIDENCE: %d original entries preserved\n", count)
    fmt.Fprintf(writer, "ARCHIVE ORIGINAL (SAME VOLUME): %s -> %s\n", dataRoot, target)
    fmt.Fprintln(writer, "No FI services or installed FI program exist; no old fi.conf is available.")
    fmt.Fprintln(writer, "This is NOT a compatibility upgrade. No old FI source state will be imported.")
    fmt.Fprintln(writer, "No FI-owned evidence is deleted. New v1 installation starts from clean custody.")
    fmt.Fprintln(writer, "Type REPLACE to move the failed-install evidence to the protected archive path, or anything else to abort:")
    fmt.Fprint(writer, "> ")
    if reader == nil {
        return "", false, errors.New("FI rollback archival requires operator input")
    }
    scan := bufio.NewScanner(reader)
    if !scan.Scan() || !fiReplacementConfirmed(scan.Text()) {
        return "", false, errors.New("FI rollback archival not approved; original state unchanged")
    }
    if err := os.Rename(dataRoot, target); err != nil {
        return "", false, fmt.Errorf("retain FI rollback evidence atomically: %w", err)
    }
    if err := verifyFreshFIArchiveBoundary(
        []string{dataRoot}, []fiRetainedTree{{From:dataRoot,To:target}},
    ); err != nil {
        return "", false, fmt.Errorf("interrupted FI replacement clean boundary not proven: %w", err)
    }
    fmt.Fprintf(writer, "PRESERVED FI ROLLBACK EVIDENCE: %s\n", target)
    return newConfig, false, nil
}
