// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package serverbaseline

import (
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"
)

// VerifyActiveReadAuthority proves a server-baseline run against its existing
// immutable source/start marker. This is READ ONLY: it cannot create a run,
// reopen a completed run or grant a new NTFS source anchor. The privileged
// FIUSNReader broker calls this for every server-wide SACL request.
func VerifyActiveReadAuthority(stateRoot string,source Source,runID string)error{
 if len(runID)==0||len(runID)>128||strings.HasPrefix(runID,".")||
  strings.TrimSpace(runID)!=runID{return errors.New("invalid server baseline privileged run identifier")}
 for _,r:=range runID{
  if r>='a'&&r<='z'||r>='A'&&r<='Z'||r>='0'&&r<='9'||r=='-'||r=='_'||r=='.'{continue}
  return errors.New("server baseline privileged run identifier contains unsafe character")
 }
 dir,err:=SourceStateDir(stateRoot,source)
 if err!=nil{return err}
 var attempt Attempt
 initialPath:=filepath.Join(dir,"initial.started.json")
 var initial Attempt
 initialErr:=readStrictJSON(initialPath,&initial)
 switch {
 case initialErr==nil&&initial.RunID==runID:
  attempt=initial
  if err:=validateAttempt(attempt,source,"Initial");err!=nil{return err}
 case initialErr!=nil&&!errors.Is(initialErr,os.ErrNotExist):
  return fmt.Errorf("unverified original server baseline attempt: %w",initialErr)
 default:
  path:=filepath.Join(dir,"runs",runID,"started.json")
  if err:=readStrictJSON(path,&attempt);err!=nil{
   return fmt.Errorf("unverified explicit server baseline attempt: %w",err)
  }
  if err:=validateAttempt(attempt,source,"ExplicitReevaluation");err!=nil{return err}
  if attempt.RunID!=runID{return errors.New("server baseline requested run differs from marker")}
 }
 if attempt.RunID!=runID{
  return errors.New("server baseline request does not match sealed-start identity")
 }
 receipt:=filepath.Join(dir,"run-"+runID+".json")
 if _,err:=os.Lstat(receipt);err==nil{
  return errors.New("server baseline already sealed; privileged read requires an active attempt")
 }else if !errors.Is(err,os.ErrNotExist){return err}
 return nil
}
