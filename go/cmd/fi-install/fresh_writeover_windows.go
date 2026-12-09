// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.
//go:build windows

package main

import (
 "bufio"
 "bytes"
 "crypto/sha256"
 "crypto/rand"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "sort"
 "strings"
 "time"
 "unsafe"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/install"
 "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc"
 "golang.org/x/sys/windows/svc/mgr"
)

// Retire clients before their shared storage authority.
var overwriteServices=[]string{"FISender","FIGovernedObservationEngine","FISecurityEngine","FIUSNEngine","FIGovernedRootCollector","FICollector","FIObjReader","FIUSNReader","FICRLRefresher","FIRootConfigUpdater","FIStorageAuthority"}

func nestedFIPath(parent,child string)bool{
 p:=strings.TrimRight(strings.ToLower(filepath.Clean(parent)),"\\")
 c:=strings.ToLower(filepath.Clean(child))
 return c==p||strings.HasPrefix(c,p+"\\")
}
func protectedFIPath(path string)bool{
 if !filepath.IsAbs(path) || len(path)<4 || path[1]!=':' || path[2]!='\\' {return false}
 for _,part:=range strings.Split(filepath.Clean(path),"\\"){
  if strings.EqualFold(part,"FI")||strings.EqualFold(part,"FI-Work")||strings.EqualFold(part,"FI-Pool"){return true}
 }
 return false
}
func writeoverOwnedTrees(dataRoot,programRoot string,old config.Config,governed []string)([]string,error){
 if old.Storage.InstallRoot!=""&&!strings.EqualFold(filepath.Clean(old.Storage.InstallRoot),filepath.Clean(programRoot)){return nil,errors.New("retired FI install root differs from fixed program directory")}
 if old.Storage.DataRoot!=""&&!strings.EqualFold(filepath.Clean(old.Storage.DataRoot),filepath.Clean(dataRoot)){return nil,errors.New("retired FI data root differs from fixed data directory")}
 choices:=[]string{dataRoot,programRoot,old.Storage.CustodyRoot,old.Storage.USNCaptureDir,old.Storage.SpoolDir,old.Storage.StageDir,old.Storage.StateDir}
 for _,v:=range old.BoundedStorage.Volumes{choices=append(choices,v.Root)}
 choices=append(choices,old.BoundedStorage.PoolPath)
 cleaned:=make([]string,0,len(choices))
 for _,p:=range choices{
  if strings.TrimSpace(p)==""{continue}
  p=filepath.Clean(p)
  if !protectedFIPath(p){return nil,fmt.Errorf("FI replacement refuses unowned directory %q",p)}
  for _,g:=range governed{
   if nestedFIPath(p,g)||nestedFIPath(g,p){return nil,fmt.Errorf("FI replacement directory %q overlaps governed data %q",p,g)}
  }
  duplicate:=false
  for _,v:=range cleaned{if strings.EqualFold(v,p){duplicate=true}}
  if !duplicate{cleaned=append(cleaned,p)}
 }
 result:=make([]string,0,len(cleaned))
 for _,p:=range cleaned{
  nested:=false
  for _,q:=range cleaned{
   if !strings.EqualFold(p,q)&&nestedFIPath(q,p){nested=true}
  }
  if !nested{result=append(result,p)}
 }
 sort.Slice(result,func(i,j int)bool{return strings.ToLower(result[i])<strings.ToLower(result[j])})
 return result,nil
}
func noReparseAncestors(path string)error{
 for current:=filepath.Clean(path);;current=filepath.Dir(current){
  wide,err:=windows.UTF16PtrFromString(current);if err!=nil{return err}
  attributes,err:=windows.GetFileAttributes(wide)
  if err==nil{
   if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{return fmt.Errorf("reparse point or mounted path is not writable FI-owned directory: %s",current)}
  }else if !errors.Is(err,windows.ERROR_FILE_NOT_FOUND)&&!errors.Is(err,windows.ERROR_PATH_NOT_FOUND){return err}
  if filepath.Dir(current)==current{break}
 }
 return nil
}
func readInstalledWriteoverConfig(path string)([]byte,config.Config,error){
 return readWriteoverConfig(path,false)
}
func readProposedWriteoverConfig(path string)([]byte,config.Config,error){
 return readWriteoverConfig(path,true)
}
func readWriteoverConfig(path string,proposal bool)([]byte,config.Config,error){
 info,err:=os.Lstat(path);if err!=nil{return nil,config.Config{},err}
 if !info.Mode().IsRegular()||info.Size()<1||info.Size()>1<<20{return nil,config.Config{},errors.New("FI configuration must be bounded regular file")}
 b,err:=os.ReadFile(path);if err!=nil{return nil,config.Config{},err}
 var c config.Config
 if proposal{c,err=config.ParseDeploymentProposal(bytes.NewReader(b))}else{c,err=config.Parse(bytes.NewReader(b))}
 if err!=nil{return nil,config.Config{},err}
 if proposal&&c.Storage.RetainedInventory!=""{return nil,config.Config{},errors.New("deployment source cannot supply FI retained identities")}
 if c.VersionID!=config.Version11{return nil,config.Config{},errors.New("FI replacement requires version 1.1 config")}
 return b,c,nil
}
// readRetiredFIOwnership inventories directories and governed roots solely for
// a destructive, explicitly approved development reset. Old runtime settings
// are not loaded, migrated, or accepted as a current FI configuration. This
// prevents a new required field (such as root baseline status) from blocking
// safe removal of the previous unreleased build.
func readRetiredFIOwnership(path string)(config.Config,error){
 info,err:=os.Lstat(path)
 if err!=nil{return config.Config{},err}
 if !info.Mode().IsRegular()||info.Size()<1||info.Size()>1<<20{
  return config.Config{},errors.New("retired FI configuration must be a bounded regular file")
 }
 raw,err:=os.ReadFile(path)
 if err!=nil{return config.Config{},err}
 var result config.Config
 var foundVersion bool
 roots:=make(map[string]bool)
 paths:=make(map[string]bool)
 scanner:=bufio.NewScanner(bytes.NewReader(raw))
 scanner.Buffer(make([]byte,4096),1024*1024)
 for scanner.Scan(){
  line:=strings.TrimSpace(scanner.Text())
  if line==""||strings.HasPrefix(line,"#"){continue}
  if !foundVersion{
   if line!="version_id: 1.1"{
    return config.Config{},errors.New("retired FI configuration must declare version_id: 1.1")
   }
   foundVersion=true
   continue
  }
  if key,value,ok:=strings.Cut(line,":");ok&&strings.TrimSpace(key)=="governed_root"{
   root:=strings.TrimSpace(value)
   if !filepath.IsAbs(root){return config.Config{},fmt.Errorf("retired FI governed root must be absolute: %q",root)}
   normalized:=strings.ToLower(filepath.Clean(root))
   if roots[normalized]{return config.Config{},fmt.Errorf("duplicate retired FI governed root %q",root)}
   roots[normalized]=true
   result.GovernedRoots=append(result.GovernedRoots,root)
   continue
  }
  key,value,ok:=strings.Cut(line,"=")
  if !ok{continue}
  key=strings.TrimSpace(key)
  if !strings.HasPrefix(key,"storage.")&&key!="sender.pool.path"{continue}
  value=strings.TrimSpace(value)
  if paths[key]{return config.Config{},fmt.Errorf("duplicate retired FI storage setting %s",key)}
  paths[key]=true
  // Only known non-path authority fields may appear in the independent
  // retired configuration. They do not expand archived directory scope.
  switch key{
  case "storage.retained_roots":
   if _,err:=config.DecodeRetainedInventory(value);err!=nil{return config.Config{},err}
   result.Storage.RetainedInventory=value
   continue
  case "storage.layout":
   if value!=config.IndependentStorageLayout{return config.Config{},errors.New("unknown retired FI custody layout")}
   result.Storage.Layout=value
   continue
  case "storage.server_writer_sid","storage.governed_writer_sid","storage.usn_writer_sid","storage.sender_writer_sid","storage.security_writer_sid","storage.governed_observation_writer_sid":
   if !strings.HasPrefix(value,"S-1-5-21-"){return config.Config{},errors.New("invalid retired FI writer authority")}
   continue
  }
  if key=="storage.working.rollover_multiplier"{continue}
  // Producer capacity settings are numeric policy, never ownership.
  // Recognize only the exact current producer and field inventory. Do
  // not parse retired capacity values as current runtime configuration;
  // duplicates and unknown keys still fail closed before any mutation.
  if strings.HasPrefix(key,"storage.producer."){
   parts:=strings.Split(key,".")
   if len(parts)!=4{return config.Config{},fmt.Errorf("invalid retired FI producer key %q",key)}
   switch parts[2]{
   case "collector","governed","usn","security","governed_observation":
   default:return config.Config{},fmt.Errorf("unknown retired FI producer %q",key)
   }
   switch parts[3]{
   case "rollover_size","rollover_multiplier","transaction_headroom","processing_headroom":continue
   default:return config.Config{},fmt.Errorf("unknown retired FI producer setting %q",key)
   }
  }
  if strings.HasPrefix(key,"storage.volume."){
   parts:=strings.Split(key,".")
   if len(parts)!=4||len(parts[2])!=1||parts[2][0]<'A'||parts[2][0]>'Z'{return config.Config{},fmt.Errorf("invalid retired FI volume key %q",key)}
   switch parts[3]{
   case "rollover_size","min_free":continue
   case "root":
    if !filepath.IsAbs(value)||!strings.EqualFold(filepath.VolumeName(value),parts[2]+":"){return config.Config{},fmt.Errorf("invalid retired FI volume root %q",value)}
    result.BoundedStorage.Volumes=append(result.BoundedStorage.Volumes,config.WorkingVolumeSettings{Drive:parts[2],Root:value})
    continue
   default:return config.Config{},fmt.Errorf("unknown retired FI volume setting %q",key)
   }
  }
  if !filepath.IsAbs(value){return config.Config{},fmt.Errorf("retired FI storage %s must be absolute: %q",key,value)}
  switch key{
  case "storage.install_root": result.Storage.InstallRoot=value
  case "storage.data_root": result.Storage.DataRoot=value
  case "storage.custody_root": result.Storage.CustodyRoot=value
  case "storage.spool_dir": result.Storage.SpoolDir=value
  case "storage.stage_dir": result.Storage.StageDir=value
  case "storage.state_dir": result.Storage.StateDir=value
  case "storage.usn_capture_dir": result.Storage.USNCaptureDir=value
  case "sender.pool.path": result.BoundedStorage.PoolPath=value
  default:return config.Config{},fmt.Errorf("unknown retired FI storage ownership %s; refusing reset",key)
  }
 }
 if err:=scanner.Err();err!=nil{return config.Config{},err}
 if !foundVersion||len(result.GovernedRoots)==0{
  return config.Config{},errors.New("retired FI ownership inventory lacks version or governed roots")
 }
 for _,key:=range []string{"storage.spool_dir","storage.stage_dir","storage.state_dir","storage.usn_capture_dir"}{
  if !paths[key]{return config.Config{},fmt.Errorf("retired FI ownership inventory missing %s",key)}
 }
 return result,nil
}

// A rolled-back FI development installation retains diagnostic logs but no
// installed config, state, binaries, or services. Reuse the strict, read-only
// SACL root audit to distinguish that state from an incomplete installation.
// Unknown content is never deleted, ignored, or treated as a fresh install.
func fiDataRootHasInstalledState(dataRoot string)(bool,error){
 info,err:=os.Lstat(dataRoot)
 if errors.Is(err,os.ErrNotExist){return false,nil}
 if err!=nil{return false,fmt.Errorf("inspect FI data root: %w",err)}
 if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{
  return false,fmt.Errorf("FI data root is not a normal directory: %s",dataRoot)
 }
 state:=filepath.Join(dataRoot,"state")
 _,err=os.Lstat(state)
 if err==nil{return true,nil}
 if !errors.Is(err,os.ErrNotExist){
  return false,fmt.Errorf("inspect FI persistent state: %w",err)
 }
 // The v1 fresh replacement can stop and retire all six services,
 // delete Program Files and remove install/state, but then fail deleting a
 // gMSA-protected custody child. The resulting custody-only tree is retained
 // evidence, NOT a clean machine and NOT a reason to delete protected files.
 // Route this exact state to the explicit same-volume archival approval.
 entries,err:=os.ReadDir(dataRoot)
 if err!=nil{return false,fmt.Errorf("inspect FI residual data root: %w",err)}
 if isKnownFIResidualRoots(entries) {
  return true,nil
 }
 // RecoverPendingWindowsSACLTransactions rejects anything except the
 // allowlisted install log directory when FI/state is absent, including
 // incomplete journal artifacts or unrelated state. It does not mutate.
 if err:=install.RecoverPendingWindowsSACLTransactions();err!=nil{
  return false,fmt.Errorf("FI data root without persistent state is not a verified diagnostic-only rollback: %w",err)
 }
 return false,nil
}

func existingFIState(dataRoot,programRoot string)(bool,error){
 // Installed program files and any existing FI service always mean that
 // this is NOT a fresh install, regardless of the ProgramData root.
 if _,err:=os.Lstat(programRoot);err==nil{
  return true,nil
 }else if !errors.Is(err,os.ErrNotExist){
  return false,fmt.Errorf("inspect FI program root: %w",err)
 }
 manager,err:=mgr.Connect()
 if err!=nil{return false,err}
 defer manager.Disconnect()
 for _,name:=range overwriteServices{
  service,err:=manager.OpenService(name)
  if err==nil{service.Close();return true,nil}
  if !errors.Is(err,windows.ERROR_SERVICE_DOES_NOT_EXIST){return false,err}
 }
 return fiDataRootHasInstalledState(dataRoot)
}
// A service can have a quoted executable and arguments. Reject ambiguous
// unquoted paths with spaces, path traversal, and execution outside the FI
// owned program directory before deleting its SCM registration.
func ownedFIServiceExecutable(programRoot,binaryPath string)bool{
 raw:=strings.TrimSpace(binaryPath)
 if raw==""{return false}
 var exe string
 if strings.HasPrefix(raw,"\""){
  end:=strings.Index(raw[1:],"\"")
  if end<0{return false}
  exe=raw[1:1+end]
 }else{
  parts:=strings.Fields(raw)
  if len(parts)==0{return false}
  exe=parts[0]
 }
 if !filepath.IsAbs(exe)||!strings.EqualFold(filepath.Ext(exe),".exe"){return false}
 exe=filepath.Clean(exe)
 return !strings.EqualFold(exe,programRoot)&&nestedFIPath(programRoot,exe)
}

// Validate ALL existing SCM registrations before stopping or deleting ANY.
// A hostile or unrelated service accidentally named FI must never be removed.
func preflightOwnedFIServices(programRoot string)error{
 manager,err:=mgr.Connect();if err!=nil{return err};defer manager.Disconnect()
 for _,name:=range overwriteServices{
  s,err:=manager.OpenService(name)
  if errors.Is(err,windows.ERROR_SERVICE_DOES_NOT_EXIST){continue}
  if err!=nil{return fmt.Errorf("inspect existing FI service %s: %w",name,err)}
  cfg,err:=s.Config()
  s.Close()
  if err!=nil{return fmt.Errorf("inspect %s SCM configuration: %w",name,err)}
  if !ownedFIServiceExecutable(programRoot,cfg.BinaryPathName){
   return fmt.Errorf("FI replacement refuses service %s outside FI program tree: %q",name,cfg.BinaryPathName)
  }
 }
 return nil
}

func retireOwnedFIServices(programRoot string)error{
 manager,err:=mgr.Connect();if err!=nil{return err};defer manager.Disconnect()
 for _,name:=range overwriteServices{
  s,err:=manager.OpenService(name)
  if errors.Is(err,windows.ERROR_SERVICE_DOES_NOT_EXIST){continue}
  if err!=nil{return err}
  cfg,err:=s.Config();if err!=nil{s.Close();return err}
  if !ownedFIServiceExecutable(programRoot,cfg.BinaryPathName){
   s.Close();return fmt.Errorf("FI service %s binary is outside FI-owned directory: %q",name,cfg.BinaryPathName)
  }
  status,err:=s.Query();if err!=nil{s.Close();return err}
  if status.State!=svc.Stopped{
   if status.State!=svc.StopPending{
    if _,err:=s.Control(svc.Stop);err!=nil{s.Close();return fmt.Errorf("stop %s: %w",name,err)}
   }
   until:=time.Now().Add(30*time.Second)
   for {
    status,err=s.Query();if err!=nil{s.Close();return err}
    if status.State==svc.Stopped{break}
    if time.Now().After(until){s.Close();return fmt.Errorf("FI service %s did not stop",name)}
    time.Sleep(200*time.Millisecond)
   }
  }
  if err:=s.Delete();err!=nil{s.Close();return fmt.Errorf("delete %s: %w",name,err)}
  if err:=s.Close();err!=nil{return err}
 }
 // DeleteService is asynchronous in the SCM. A fresh install must never
 // re-register an FI service still marked for deletion.
 for _,name:=range overwriteServices{
  deadline:=time.Now().Add(30*time.Second)
  for {
   s,err:=manager.OpenService(name)
   if errors.Is(err,windows.ERROR_SERVICE_DOES_NOT_EXIST){break}
   if err==nil{s.Close()} else if !errors.Is(err,windows.ERROR_SERVICE_MARKED_FOR_DELETE){
    return fmt.Errorf("verify retired FI service %s: %w",name,err)
   }
   if time.Now().After(deadline){return fmt.Errorf("FI service %s still exists after DeleteService; fresh install blocked",name)}
   time.Sleep(200*time.Millisecond)
  }
 }
 return nil
}

// fiReplacementConfirmed deliberately requires one exact keyword. It does
// not accept old writeover prompts, prefixes, or casual yes/no answers.
type fiRetainedDirectoryIdentity struct {
 VolumeSerial uint32
 FileIndex uint64
}
type fiRetainedTree struct{
 From,To string
 Identity fiRetainedDirectoryIdentity
}

// A retained name is not proof of ownership. Capture the kernel directory
// identity before archival and require the same object after the rename.
// No child traversal or following a reparse point is permitted.
func retainedDirectoryIdentity(path string)(fiRetainedDirectoryIdentity,error){
 var zero fiRetainedDirectoryIdentity
 if err:=noReparseAncestors(path);err!=nil{return zero,err}
 name,err:=windows.UTF16PtrFromString(path)
 if err!=nil{return zero,err}
 h,err:=windows.CreateFile(name,windows.FILE_READ_ATTRIBUTES,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if err!=nil{return zero,err}
 defer windows.CloseHandle(h)
 var info windows.ByHandleFileInformation
 if err:=windows.GetFileInformationByHandle(h,&info);err!=nil{return zero,err}
 if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY==0||info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{return zero,errors.New("FI retained identity is not a plain directory")}
 id:=fiRetainedDirectoryIdentity{VolumeSerial:info.VolumeSerialNumber,FileIndex:uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)}
 if id.FileIndex==0{return zero,errors.New("FI retained directory has no native file identity")}
 return id,nil
}

// Preflight every tree before the FIRST mutation. A directory rename within
// the same parent is an NTFS same-volume move: no recursion, no child delete,
// no DACL reset, and no traversal of a protected spool or USN queue. If an
// OS-level sharing violation interrupts the move, already archived trees
// remain as evidence and the installer returns an error instead of reusing
// any old state.
func archiveFIOnlyTrees(dirs []string)([]fiRetainedTree,error){
 if len(dirs)==0{return nil,errors.New("FI-only archival requires nonempty approved roots")}
 var nonce [12]byte
 if _,err:=rand.Read(nonce[:]);err!=nil{return nil,err}
 suffix:="retained-"+time.Now().UTC().Format("20060102T150405Z")+"-"+hex.EncodeToString(nonce[:])
 planned:=make([]fiRetainedTree,0,len(dirs))
 for _,p:=range dirs{
  p=filepath.Clean(p)
  if !protectedFIPath(p){return nil,fmt.Errorf("FI archival root outside FI-owned namespace: %q",p)}
  if err:=noReparseAncestors(p);err!=nil{return nil,err}
  info,err:=os.Lstat(p)
  if err!=nil{return nil,fmt.Errorf("FI archival original unavailable %q: %w",p,err)}
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{
   return nil,fmt.Errorf("FI archival original is not a plain directory: %s",p)
  }
  archived:=p+"-"+suffix
  if _,err:=os.Lstat(archived);err==nil{
   return nil,fmt.Errorf("FI retained archive path already exists: %s",archived)
  }else if !errors.Is(err,os.ErrNotExist){return nil,err}
  id,err:=retainedDirectoryIdentity(p)
  if err!=nil{return nil,fmt.Errorf("verify original FI archival identity %q: %w",p,err)}
  planned=append(planned,fiRetainedTree{From:p,To:archived,Identity:id})
 }
 var archived []fiRetainedTree
 for _,item:=range planned{
  current,err:=retainedDirectoryIdentity(item.From)
  if err!=nil||current!=item.Identity{return archived,errors.Join(err,fmt.Errorf("FI archival source identity changed: %q",item.From))}
  if err:=os.Rename(item.From,item.To);err!=nil{
   return archived,fmt.Errorf("FI-only archival of %q failed (previous archives retained): %w",item.From,err)
  }
  archived=append(archived,item)
  current,err=retainedDirectoryIdentity(item.To)
  if err!=nil||current!=item.Identity{return archived,errors.Join(err,fmt.Errorf("FI retained identity differs after archival: %q",item.To))}
 }
 return archived,nil
}

// verifyFreshFIArchiveBoundary proves that the old FI-owned roots (including
// publication intents, capture cursors and quarantined spool children) are
// no longer active after same-directory archival. An archive is evidence,
// never part of the new FI custody epoch. A missing or reintroduced root
// fails closed; it is never silently treated as an empty source state.
func verifyFreshFIArchiveBoundary(originals []string, archived []fiRetainedTree) error {
 if len(originals)==0||len(originals)!=len(archived){
  return fmt.Errorf("FI replacement archival count mismatch: expected %d, got %d",len(originals),len(archived))
 }
 expected:=make(map[string]bool,len(originals))
 for _,root:=range originals{
  if !filepath.IsAbs(root)||!protectedFIPath(root){return fmt.Errorf("unsafe FI original root %q",root)}
  name:=strings.ToLower(filepath.Clean(root))
  if expected[name]{return fmt.Errorf("duplicate FI original root %q",root)}
  expected[name]=true
 }
 for _,entry:=range archived{
  from:=strings.ToLower(filepath.Clean(entry.From))
  if !expected[from]{return fmt.Errorf("unapproved FI archive source %q",entry.From)}
  delete(expected,from)
  if !strings.EqualFold(filepath.Dir(entry.From),filepath.Dir(entry.To))||
   !strings.HasPrefix(strings.ToLower(filepath.Base(entry.To)),strings.ToLower(filepath.Base(entry.From))+"-retained-"){
   return fmt.Errorf("FI archive path is not a same-parent retained root: %q",entry.To)
  }
  if err:=noReparseAncestors(entry.To);err!=nil{return fmt.Errorf("FI archive target not trustworthy %q: %w",entry.To,err)}
  info,err:=os.Lstat(entry.To)
  if err!=nil{return fmt.Errorf("FI replacement evidence archive missing %q: %w",entry.To,err)}
  if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return fmt.Errorf("FI replacement archive is not a directory: %q",entry.To)}
  id,err:=retainedDirectoryIdentity(entry.To)
  if err!=nil||entry.Identity.FileIndex==0||id!=entry.Identity{
   return errors.Join(err,fmt.Errorf("FI replacement archive is not the original directory: %q",entry.To))
  }
  if _,err:=os.Lstat(entry.From);err==nil{
   return fmt.Errorf("FI replacement original root still active: %q",entry.From)
  }else if !errors.Is(err,os.ErrNotExist){
   return fmt.Errorf("FI replacement cannot verify original root is absent %q: %w",entry.From,err)
  }
 }
 if len(expected)!=0{return fmt.Errorf("unaccounted FI replacement roots: %d",len(expected))}
 return nil
}

// Standalone baseline workers are not SCM services. If one survives
// FICollector shutdown it may still hold, write, or recreate a former
// custody tree. Never archive active FI runtime paths in that state.
func isFIReplacementRuntimeProcess(name string)bool{
 switch strings.ToLower(strings.TrimSpace(name)){
 case "fi-collector.exe","fi-sender.exe","fi-usn-reader.exe",
  "fi-obj-reader.exe","fi-crl-refresher.exe","fi-root-config-updater.exe",
  "fi-root-evaluation.exe","fi-governed-root-collector.exe","fi-server-baseline.exe",
  "fi-volume-inventory.exe":
  return true
 default:return false
 }
}

func verifyNoFIRuntimeProcesses()error{
 snapshot,err:=windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS,0)
 if err!=nil{return fmt.Errorf("cannot enumerate FI processes before replacing custody: %w",err)}
 defer windows.CloseHandle(snapshot)
 var entry windows.ProcessEntry32
 entry.Size=uint32(unsafe.Sizeof(entry))
 err=windows.Process32First(snapshot,&entry)
 if errors.Is(err,windows.ERROR_NO_MORE_FILES){return nil}
 if err!=nil{return fmt.Errorf("cannot start FI process inventory: %w",err)}
 for{
  name:=windows.UTF16ToString(entry.ExeFile[:])
  if isFIReplacementRuntimeProcess(name){
   return fmt.Errorf("FI runtime process %s PID=%d remains active after SCM shutdown; REPLACE refuses to archive live custody",name,entry.ProcessID)
  }
  err=windows.Process32Next(snapshot,&entry)
  if errors.Is(err,windows.ERROR_NO_MORE_FILES){return nil}
  if err!=nil{return fmt.Errorf("cannot complete FI process inventory: %w",err)}
 }
}

func verifyRetiredFIServices()error{
 manager,err:=mgr.Connect();if err!=nil{return fmt.Errorf("verify FI service retirement: %w",err)}
 defer manager.Disconnect()
 for _,name:=range overwriteServices{
  service,openErr:=manager.OpenService(name)
  if openErr==nil{service.Close();return fmt.Errorf("FI service %s remains registered after replacement",name)}
  if !errors.Is(openErr,windows.ERROR_SERVICE_DOES_NOT_EXIST){
   return fmt.Errorf("FI service %s retirement cannot be proven: %w",name,openErr)
  }
 }
 return nil
}

func fiReplacementConfirmed(input string)bool{return input=="REPLACE"}

// First-release development replacement is NEVER an upgrade or a reuse of
// an obsolete fi.conf. The old config is only read for exact FI-owned deletion
// inventory. Operator must supply a distinct, complete new config explicitly.
func selectFreshReplacementConfig(configArgument,oldPath string)(string,error){
 selected:=strings.TrimSpace(configArgument)
 if selected==""{
  return "",errors.New("FI first-release replacement requires an explicit NEW -config; prior development configuration is never reused")
 }
 if !filepath.IsAbs(selected)||strings.EqualFold(filepath.Clean(selected),filepath.Clean(oldPath)){
  return "",errors.New("FI replacement -config must be an absolute, separate new configuration file, not the retired installed fi.conf")
 }
 return selected,nil
}

// This function is called BEFORE installation transcript creation. It reads
// the selected config into memory, validates the NEW source-volume layout,
// authenticates the signed replacement payload, then requests explicit FI-only
// destructive consent. Neither governed files nor AD/PKI are reset.
func freshOverwriteFI(configArgument string,inline bool,reader io.Reader,writer io.Writer,retained ...*string)(string,bool,error){
 if len(retained)>1{return "",false,errors.New("invalid retained inventory output")}
 if len(retained)==1&&retained[0]!=nil{*retained[0]=""}
 pd,pf:=os.Getenv("ProgramData"),os.Getenv("ProgramFiles")
 if pd==""||pf==""{return "",false,errors.New("missing Windows ProgramData/ProgramFiles")}
 dataRoot,programRoot:=filepath.Join(pd,"FI"),filepath.Join(pf,"FI")
 present,err:=existingFIState(dataRoot,programRoot);if err!=nil{return "",false,err}
 if !present && strings.TrimSpace(configArgument)!=""{
  _,proposal,parseErr:=readProposedWriteoverConfig(configArgument)
  if parseErr==nil&&proposal.BoundedStorage.Configured(){
   roots:=[]string{proposal.BoundedStorage.PoolPath}
   for _,v:=range proposal.BoundedStorage.Volumes{roots=append(roots,v.Root)}
   for _,p:=range roots{
    if _,err:=os.Lstat(p);err==nil{present=true;break}else if !errors.Is(err,os.ErrNotExist){return "",false,err}
   }
  }
 }
 if !present{return configArgument,false,nil}
 if inline{return "",false,errors.New("existing FI replacement requires one complete, explicitly selected new -config; inline override and prior configuration reuse are forbidden")}
 oldPath:=filepath.Join(dataRoot,"config","fi.conf")
 selectedPath,err:=selectFreshReplacementConfig(configArgument,oldPath)
 if err!=nil{return "",false,err}
 // A failed v1 Approval 2 rollback may leave protected custody evidence but
 // no installed config, program tree, or SCM services. That is neither a
 // fresh FI-free host nor a valid prior deployment to migrate or erase.
 // Retain the entire failed-install tree under explicit operator approval.
 if _,statErr:=os.Lstat(oldPath);errors.Is(statErr,os.ErrNotExist){
   return retireFailedFIOnlyRollbackEvidence(dataRoot,programRoot,selectedPath,reader,writer,retained...)
 }else if statErr!=nil{
   return "",false,fmt.Errorf("inspect retired FI installed config: %w",statErr)
 }
 old,err:=readRetiredFIOwnership(oldPath)
 if err!=nil{return "",false,fmt.Errorf("cannot locate prior FI persistent storage; replacement refused: %w",err)}
 raw,selected,err:=readProposedWriteoverConfig(selectedPath)
 if err!=nil{return "",false,fmt.Errorf("selected FI replacement config %q: %w",selectedPath,err)}
 if err:=usn.VerifyVolumeSourceStorageIsolation(selected);err!=nil{
  return "",false,fmt.Errorf("selected configuration would recreate volume USN capture feedback; supply corrected -config: %w",err)
 }
 if err:=install.ValidateGovernedRootsForInstall(selected.GovernedRoots);err!=nil{return "",false,err}
 dirs,err:=writeoverOwnedTrees(dataRoot,programRoot,old,append(append([]string{},old.GovernedRoots...),selected.GovernedRoots...))
 if err!=nil{return "",false,err}
 dirs,err=existingFIArchiveRoots(dirs);if err!=nil{return "",false,err}
 for _,p:=range dirs{if err:=noReparseAncestors(p);err!=nil{return "",false,err}}
 // Existing SACL transaction journals represent unresolved Windows security
 // mutations. Deleting their evidence would make an unsafe rewrite look clean.
 // Check the *old* FI state before any writeover deletes the state directory.
 var saclErr error
 if old.Storage.Layout==config.IndependentStorageLayout{
  saclErr=install.CheckRetiredIndependentSACLTransactions(old)
 }else{
  saclErr=install.RecoverPendingWindowsSACLTransactions()
 }
 if saclErr!=nil{
  return "",false,fmt.Errorf("unresolved FI SACL security journal must be investigated before FI-only replacement: %w",saclErr)
 }
 exe,err:=os.Executable();if err!=nil{return "",false,err}
 if nestedFIPath(programRoot,exe){return "",false,errors.New("FI replacement installer cannot run from installed FI program tree")}
 if err:=preflightOwnedFIServices(programRoot);err!=nil{
  return "",false,fmt.Errorf("FI-only SCM ownership preflight: %w",err)
 }
 release:=install.Discover().Package
 if !release.ManifestValid||!release.PayloadHashesMatch||!release.InstallerAuthenticodeTrusted||
  !release.InstallerAuthenticodeSignerAuthorized||!release.AuthenticodeFilesTrusted||
  !release.AuthenticodeSignersAuthorized||!release.AuthenticodeSignerIdentitiesComplete{
  return "",false,fmt.Errorf("replacement signed FI package authentication failed: %s",release.Error)
 }
 hash:=sha256.Sum256(raw)
 fmt.Fprintf(writer,"FI FRESH REPLACEMENT: prior FI found; config=%s SHA256=%s\n",selectedPath,hex.EncodeToString(hash[:]))
 fmt.Fprintln(writer,"FI-only services will be retired; FI-owned program and custody trees are preserved by same-volume directory renames, not recursively deleted.")
 for _,p:=range dirs{fmt.Fprintf(writer,"ARCHIVE FI-OWNED: %s\n",p)}
 fmt.Fprintf(writer,"GOVERNED ROOTS PRESERVED: %s\n",strings.Join(selected.GovernedRoots,", "))
 fmt.Fprintln(writer,"AD, PKI, Windows, and governed file data are not deleted.")
 fmt.Fprintln(writer,"Retained FI state is not imported into the new v1 installation.")
 fmt.Fprintln(writer,"Type REPLACE to authorize retaining these FI-only trees as archives, or anything else to abort:")
 fmt.Fprint(writer,"> ")
 if reader==nil{return "",false,errors.New("operator input missing")}
 scanner:=bufio.NewScanner(reader)
 if !scanner.Scan(){return "",false,errors.New("FI replacement consent missing")}
 if !fiReplacementConfirmed(scanner.Text()){return "",false,errors.New("FI replacement not approved; nothing deleted")}
 staged,err:=os.CreateTemp("","fi-writeover-config-*.conf");if err!=nil{return "",false,err}
 stagedPath:=staged.Name()
 retainStaged:=false
 defer func(){if !retainStaged{_ = os.Remove(stagedPath)}}()
 if err:=staged.Chmod(0600);err!=nil{staged.Close();os.Remove(stagedPath);return "",false,err}
 if _,err:=staged.Write(raw);err!=nil{staged.Close();os.Remove(stagedPath);return "",false,err}
 if err:=staged.Sync();err!=nil{staged.Close();os.Remove(stagedPath);return "",false,err}
 if err:=staged.Close();err!=nil{return "",false,err}
 if err:=retireOwnedFIServices(programRoot);err!=nil{return "",false,fmt.Errorf("FI service retirement blocked, no fresh install: %w",err)}
 if err:=verifyNoFIRuntimeProcesses();err!=nil{return "",false,err}
 // FI source custody deliberately denies administrator child deletion.
 // The ONLY safe development replacement is same-volume archive, preserving
 // original source evidence while starting a new, independent custody epoch.
 archives,err:=archiveFIOnlyTrees(dirs)
 if err!=nil{return "",false,err}
 // No new FI epoch may start while old active source/custody roots or SCM
 // registrations remain. Verify this AFTER the archival operations and
 // BEFORE returning control to the fresh-install planner.
 if err:=verifyFreshFIArchiveBoundary(dirs,archives);err!=nil{
  return "",false,fmt.Errorf("FI clean replacement boundary could not be proven: %w",err)
 }
 if err:=verifyRetiredFIServices();err!=nil{return "",false,err}
 if err:=captureRetainedInventory(old.Storage.RetainedInventory,archives,retained);err!=nil{return "",false,err}
 for _,entry:=range archives{
  fmt.Fprintf(writer,"PRESERVED FI TREE: %s -> %s\n",entry.From,entry.To)
 }
 fmt.Fprintf(writer,"FI-only source replacement staged; clean FI-owned roots and retired SCM services VERIFIED; starting independent source custody with SHA-bound config at %s\n",stagedPath)
 retainStaged=true
 return stagedPath,true,nil
}

 // A partial installation may never have created every configured directory.
 // Archive only present roots; an absent root is already clean.
 func existingFIArchiveRoots(dirs []string)([]string,error){
  var present []string
  for _,p:=range dirs{
   if err:=noReparseAncestors(p);err!=nil{return nil,err}
   info,err:=os.Lstat(p)
   if errors.Is(err,os.ErrNotExist){continue}
   if err!=nil{return nil,err}
   if !info.IsDir()||info.Mode()&os.ModeSymlink!=0{return nil,fmt.Errorf("FI replacement root is not a plain directory: %s",p)}
   present=append(present,p)
  }
  return present,nil
 }

 // Carry only previously recorded, still identical directories and newly
 // verified archive objects. Never adopt an object by its name alone.
 func captureRetainedInventory(prior string,archives []fiRetainedTree,out []*string)error{
  if len(out)==0||out[0]==nil{return nil}
  previous,err:=config.DecodeRetainedInventory(prior)
  if err!=nil{return err}
  var items []config.RetainedDirectory
  for _,item:=range previous{
   if _,err:=os.Lstat(item.Path);errors.Is(err,os.ErrNotExist){continue}else if err!=nil{return err}
   id,err:=retainedDirectoryIdentity(item.Path)
   if err!=nil||id.VolumeSerial!=item.VolumeSerial||id.FileIndex!=item.FileIndex{return errors.Join(err,fmt.Errorf("FI previously retained identity changed: %q",item.Path))}
   items=append(items,item)
  }
  for _,a:=range archives{
   id,err:=retainedDirectoryIdentity(a.To)
   if err!=nil||id!=a.Identity{return errors.Join(err,fmt.Errorf("FI retained identity changed before config binding: %q",a.To))}
   items=append(items,config.RetainedDirectory{Path:a.To,VolumeSerial:id.VolumeSerial,FileIndex:id.FileIndex})
  }
  encoded,err:=config.EncodeRetainedInventory(items)
  if err!=nil{return err}
  *out[0]=encoded
  return nil
 }
