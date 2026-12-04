// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
)

// These tests use fresh temporary directories only. They never read or
// change the host's actual FI installation state or Windows audit settings.
func TestWindowsSACLStartupNoFIOnFreshHost(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	if err := RecoverPendingWindowsSACLTransactions(); err != nil {
		t.Fatalf("fresh host should have no SACL recovery state: %v", err)
	}
}

func TestWindowsSACLStartupExistingFIRootWithoutStateFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	if err := os.Mkdir(filepath.Join(dir, "FI"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RecoverPendingWindowsSACLTransactions(); err == nil {
		t.Fatal("existing FI root with missing persistent state accepted")
	}
}

// Approval-2 rollback leaves durable install diagnostics but may remove FI/state.
// The next installation must not mistake its own preflight transcript for an
// unresolved SACL rollback transaction.
func TestWindowsSACLStartupInstallLogOnlyAfterFailedFreshInstall(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	logs := filepath.Join(dir, "FI", "install")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"install.log",
		"install-20261128T214750.763349900Z.json",
	} {
		if err := os.WriteFile(filepath.Join(logs, name), []byte("prior install diagnostic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RecoverPendingWindowsSACLTransactions(); err != nil {
		t.Fatalf("installer-owned logs alone must not block a fresh retry: %v", err)
	}
	if err := fiSACLEnsureNoPending(); err != nil {
		t.Fatalf("SACL mutation preflight must accept the same verified log-only retry: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "FI", "state")); !os.IsNotExist(err) {
		t.Fatalf("recovery preflight must not create FI/state; got %v", err)
	}
}

func TestWindowsSACLStartupOtherFIArtifactsWithoutStateStayBlocked(t *testing.T) {
	for _, extra := range []string{"config", "usn-capture", "state-old", "fi-sacl-rollback-untouched.json"} {
		t.Run(extra, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("ProgramData", dir)
			logs := filepath.Join(dir, "FI", "install")
			if err := os.MkdirAll(logs, 0o700); err != nil { t.Fatal(err) }
			if err := os.WriteFile(filepath.Join(logs, "install.log"), []byte("diagnostic"), 0o600); err != nil { t.Fatal(err) }
			if err := os.Mkdir(filepath.Join(dir, "FI", extra), 0o700); err != nil { t.Fatal(err) }
			if err := RecoverPendingWindowsSACLTransactions(); err == nil {
				t.Fatalf("unrelated FI %q left without state must block", extra)
			}
			if err := fiSACLEnsureNoPending(); err == nil {
				t.Fatalf("SACL apply preflight accepted unrelated FI %q left without state", extra)
			}
		})
	}
}

func TestWindowsSACLStartupUnexpectedLogEntryWithoutStateStayBlocked(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	logs := filepath.Join(dir, "FI", "install")
	if err := os.MkdirAll(logs, 0o700); err != nil { t.Fatal(err) }
	if err := os.WriteFile(filepath.Join(logs, "arbitrary.dat"), []byte("unknown"), 0o600); err != nil { t.Fatal(err) }
	if err := RecoverPendingWindowsSACLTransactions(); err == nil {
		t.Fatal("unrecognized FI install diagnostic artifact must block")
	}
}

func TestWindowsSACLStartupEmptyStateIsSafe(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	if err := os.MkdirAll(filepath.Join(dir, "FI", "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RecoverPendingWindowsSACLTransactions(); err != nil {
		t.Fatalf("empty FI state should have no pending SACL journal: %v", err)
	}
}

func TestWindowsSACLStartupIncompleteMarkerFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	state := filepath.Join(dir, "FI", "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(state, fiSACLJournalPrefix+"truncated.incomplete")
	if err := os.WriteFile(marker, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := RecoverPendingWindowsSACLTransactions()
	if err == nil || !strings.Contains(err.Error(), "incomplete SACL journal") {
		t.Fatalf("truncated journal must block startup, got: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("failed recovery must retain marker: %v", err)
	}
}

func TestWindowsSACLStartupCorruptCompleteJournalFailsClosed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	state := filepath.Join(dir, "FI", "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(state, fiSACLJournalPrefix+"corrupt.json")
	if err := os.WriteFile(journal, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := RecoverPendingWindowsSACLTransactions()
	if err == nil || !strings.Contains(err.Error(), "legacy SACL rollback journal requires investigation") {
		t.Fatalf("corrupt complete journal must block startup, got: %v", err)
	}
	if _, err := os.Stat(journal); err != nil {
		t.Fatalf("failed recovery must retain journal: %v", err)
	}
}

func TestWindowsSACLStartupMultipleArtifactsFailsBeforeMutation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	state := filepath.Join(dir, "FI", "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{fiSACLJournalPrefix + "first.json", fiSACLJournalPrefix + "second.incomplete"} {
		if err := os.WriteFile(filepath.Join(state, name), []byte("not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := RecoverPendingWindowsSACLTransactions()
	if err == nil || !strings.Contains(err.Error(), "multiple SACL rollback artifacts") {
		t.Fatalf("multiple rollback artifacts must block without changing SACL: %v", err)
	}
}

// A syntactically valid legacy rollback journal must not authorize Windows
// security descriptor mutation on startup. Recovery is now a read-only gate.
func TestWindowsSACLStartupValidLegacyJournalNotReplayed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	state := filepath.Join(dir, "FI", "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := fiSACLJournal{
		Version: fiSACLJournalVersion, TransactionID: "20261016T090000.000000000Z",
		Roots:   []string{`C:\Nonexistent`},
		Entries: []fiSACLJournalEntry{{Path: `C:\Nonexistent`, SDDL: "S:"}},
	}
	checksum, err := fiSACLJournalChecksum(journal)
	if err != nil {
		t.Fatal(err)
	}
	bytes, err := json.Marshal(fiSACLJournalFile{SHA256: checksum, Journal: journal})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, fiSACLJournalPrefix+journal.TransactionID+".json")
	if err := os.WriteFile(path, bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RecoverPendingWindowsSACLTransactions(); err == nil || !strings.Contains(err.Error(), "legacy SACL rollback journal") {
		t.Fatalf("legacy preimage must block without restore: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("legacy journal unexpectedly removed: %v", err)
	}
}

func TestRetiredIndependentSACLAudit(t *testing.T){
 for _,scenario:=range []string{"clean","legacy-marker","collector-marker","governed-marker","usn-marker","sender-marker","missing-state","wrong-path"}{
  t.Run(scenario,func(t *testing.T){
   pd:=t.TempDir();t.Setenv("ProgramData",pd)
   root:=filepath.Join(pd,"FI")
   custody:=filepath.Join(root,"custody")
   var old config.Config
   old.Storage.Layout=config.IndependentStorageLayout
   old.Storage.CustodyRoot=custody
   old.Storage.StateDir=filepath.Join(custody,"collector","state")
   old.Storage.SpoolDir=filepath.Join(custody,"collector","spool")
   old.Storage.StageDir=filepath.Join(custody,"sender","stage")
   old.Storage.USNCaptureDir=filepath.Join(custody,"usn","capture")
   for _,name:=range []string{"collector","governed-collector","usn","sender"}{
    if err:=os.MkdirAll(filepath.Join(custody,name,"state"),0700);err!=nil{t.Fatal(err)}
   }
   var marker string
   switch scenario{
   case "legacy-marker":
    dir:=filepath.Join(root,"state")
    if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
    marker=filepath.Join(dir,fiSACLJournalPrefix+"legacy.incomplete")
   case "collector-marker","governed-marker","usn-marker","sender-marker":
    name:=strings.TrimSuffix(scenario,"-marker")
    if name=="governed"{name="governed-collector"}
    marker=filepath.Join(custody,name,"state",fiSACLJournalPrefix+"pending.incomplete")
   case "missing-state":
    if err:=os.Remove(filepath.Join(custody,"usn","state"));err!=nil{t.Fatal(err)}
   case "wrong-path":
    old.Storage.StateDir=filepath.Join(custody,"sender","state")
   }
   if marker!=""{if err:=os.WriteFile(marker,[]byte("unresolved"),0600);err!=nil{t.Fatal(err)}}
   err:=CheckRetiredIndependentSACLTransactions(old)
   if (err==nil)!=(scenario=="clean"){t.Fatalf("scenario=%s unexpected result: %v",scenario,err)}
   if marker!=""{if _,err:=os.Stat(marker);err!=nil{t.Fatalf("audit removed evidence: %v",err)}}
   if scenario=="clean"{if _,err:=os.Lstat(filepath.Join(root,"state"));!os.IsNotExist(err){t.Fatal("audit created legacy state")}}
  })
 }
}


func TestRetiredBoundedSACLNamespacesFollowVolumePlacement(t *testing.T){
 var old config.Config
 old.Storage.Layout=config.IndependentStorageLayout
 old.Storage.CustodyRoot=`C:\ProgramData\FI\custody`
 old.GovernedRoots=[]string{`G:\FI-Test`}
 old.BoundedStorage.Volumes=[]config.WorkingVolumeSettings{{Drive:"C",Root:old.Storage.CustodyRoot},{Drive:"G",Root:`G:\FI-Work`}}
 old.BoundedStorage.PoolPath=`G:\FI-Pool`
 dirs,err:=retiredIndependentSACLNamespaces(`C:\ProgramData\FI`,old)
 if err!=nil{t.Fatal(err)}
 got:=map[string]bool{}
 for _,d:=range dirs{got[d.Path]=d.Required}
 for path,required:=range map[string]bool{
  `C:\ProgramData\FI\custody\collector\state`:true,
  `C:\ProgramData\FI\custody\usn\state`:true,
  `C:\ProgramData\FI\custody\governed-collector\state`:false,
  `C:\ProgramData\FI\custody\security\state`:true,
  `C:\ProgramData\FI\custody\sender\state`:true,
  `G:\FI-Work\collector\state`:true,
  `G:\FI-Work\usn\state`:true,
  `G:\FI-Work\governed-collector\state`:true,
  `G:\FI-Work\security\state`:false,
  `G:\FI-Work\sender\state`:false,
  `G:\FI-Pool`:true,
 }{
  value,exists:=got[path]
  if !exists||value!=required{t.Fatalf("%s: got required=%v exists=%v want %v",path,value,exists,required)}
 }
 old.BoundedStorage.Volumes=old.BoundedStorage.Volumes[:1]
 if _,err:=retiredIndependentSACLNamespaces(`C:\ProgramData\FI`,old);err==nil{t.Fatal("missing retired governed/pool volume accepted")}
}

func TestRetiredBoundedSACLAuditRequiredAndOptionalNamespaces(t *testing.T){
 for _,scenario:=range []string{"clean","governed-marker","security-marker","pool-marker","optional-marker","missing-required"}{
  t.Run(scenario,func(t *testing.T){
   root:=t.TempDir()
   var dirs []retiredSACLNamespace
   for _,name:=range []string{"collector","usn","governed","security","sender","pool"}{
    path:=filepath.Join(root,name)
    dirs=append(dirs,retiredSACLNamespace{path,true})
    if scenario=="missing-required"&&name=="governed"{continue}
    if err:=os.Mkdir(path,0700);err!=nil{t.Fatal(err)}
   }
   optional:=filepath.Join(root,"unused-governed")
   dirs=append(dirs,retiredSACLNamespace{optional,false})
   marker:=""
   if strings.HasSuffix(scenario,"-marker"){
    dir:=filepath.Join(root,strings.TrimSuffix(scenario,"-marker"))
    if scenario=="optional-marker"{dir=optional;if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}}
    marker=filepath.Join(dir,fiSACLJournalPrefix+"pending.incomplete")
    if err:=os.WriteFile(marker,[]byte("preserve"),0600);err!=nil{t.Fatal(err)}
   }
   err:=auditRetiredSACLNamespaces(dirs)
   if (err==nil)!=(scenario=="clean"){t.Fatalf("%s: %v",scenario,err)}
   if marker!=""{if _,err:=os.Stat(marker);err!=nil{t.Fatal("marker removed",err)}}
  })
 }
}
