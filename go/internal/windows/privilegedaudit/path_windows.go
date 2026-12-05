// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package privilegedaudit

import (
 "errors"
 "os"
 "path/filepath"
)

// The privileged FIUSNReader writes here, OUTSIDE the captured-only
// collector custody subtree. No additional principal gets write access to
// the FI-original USN source, spool, stage, or state. Native USN captures
// activity at this separate directory normally, without a FI-only claim.
const DirectoryName="privileged-access"
const AuditName="server-baseline-sacl.jsonl"

func Directory()(string,error){
 programData:=os.Getenv("ProgramData")
 if !filepath.IsAbs(programData){
  return "",errors.New("FI privileged audit requires absolute ProgramData")
 }
 return DirectoryForDataRoot(filepath.Join(filepath.Clean(programData),"FI"))
}
// DirectoryForDataRoot derives the fixed helper directory from the installed
// FI data root. It never accepts a caller-provided additional ignore path.
func DirectoryForDataRoot(root string)(string,error){
 if !filepath.IsAbs(root)||filepath.Clean(root)!=root||filepath.Base(root)=="."||filepath.Dir(root)==root{return "",errors.New("FI privileged audit requires a canonical absolute data root")}
 return filepath.Join(root,DirectoryName),nil
}
func File()(string,error){
 dir,err:=Directory()
 if err!=nil{return "",err}
 return filepath.Join(dir,AuditName),nil
}
