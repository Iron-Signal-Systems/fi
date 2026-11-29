// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package ntfs

import (
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// EnumerateObservedDirectory lists children only after re-opening and proving
// that this directory remains the exact already-observed NTFS object.
// The caller owns durable task staging and MUST checkpoint the parent only
// after all staged children, observation batches and manifests are durable.
// Paths are NOT historical facts and are revalidated when processed later.
// This is NOT a point-in-time directory snapshot under concurrent mutation.
func EnumerateObservedDirectory(ctx context.Context,path string,
 expected Observation,visit func(string)error)error{
 if ctx==nil||visit==nil{return errors.New("background directory enumeration requires context and visitor")}
 if expected.SubjectKind!=records.SubjectDirectory ||
  expected.Reparse.State==records.ReparseStatePresent{
  return errors.New("root evaluator will not recurse into non-directory or reparse point")
 }
 if err:=waitForBackgroundIO(ctx);err!=nil{return err}
 directory,err:=os.Open(path)
 if err!=nil{return err}
 defer directory.Close()
 if err:=verifyWalkDirectoryIdentity(directory,expected);err!=nil{return err}
 for{
  if err:=waitForBackgroundIO(ctx);err!=nil{return err}
  entries,readErr:=directory.ReadDir(walkDirectoryBatchSize)
  for _,entry:=range entries{
   if err:=waitForBackgroundIO(ctx);err!=nil{return err}
   if err:=visit(filepath.Join(path,entry.Name()));err!=nil{return err}
  }
  if readErr==io.EOF{return nil}
  if readErr!=nil{return readErr}
 }
}
