// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "os"
    "path/filepath"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/windows/ntfs"
)

func TestGovernedDelegationDoesNotSuppressSiblingOrCaseDistinctPath(t *testing.T){
    roots:=[]string{`G:\FI-Test`}
    for _,path:=range []string{`G:\FI-Test`,`G:\FI-Test\nested\item.txt`}{
        if !delegatedGovernedNamespace(path,roots){t.Fatalf("governed path not delegated: %q",path)}
    }
    for _,path:=range []string{`G:\`,`G:\FI-Test-Other`,`G:\FI-Test2\item.txt`,`G:\fi-test\case-sensitive.txt`,`C:\FI-Test`}{
        if delegatedGovernedNamespace(path,roots){t.Fatalf("unrelated path delegated: %q",path)}
    }
    if !delegatedGovernedNamespace(`G:\file.txt`,[]string{`G:\`}){t.Fatal("whole governed volume not delegated")}
}

func TestServerPartitionWitnessFencesOldAndChangedWork(t *testing.T){
    old:=t.TempDir()
    if err:=os.WriteFile(filepath.Join(old,"progress.json"),[]byte("{}"),0600);err!=nil{t.Fatal(err)}
    first:=serverBaselinePartition{Version:"fi-server-baseline-partition/1",
        Server:ntfs.BaselineNamespace{Requested:`G:\`},
        Governed:[]ntfs.BaselineNamespace{},Delegated:[]string{`G:\FI-Test`}}
    if err:=verifyServerBaselinePartition(old,first);err==nil{t.Fatal("legacy queue accepted without ownership witness")}
    fresh:=filepath.Join(t.TempDir(),"new-run")
    if err:=verifyServerBaselinePartition(fresh,first);err!=nil{t.Fatal(err)}
    if err:=verifyServerBaselinePartition(fresh,first);err!=nil{t.Fatalf("same scope cannot resume: %v",err)}
    changed:=first
    changed.Delegated=[]string{`G:\different`}
    if err:=verifyServerBaselinePartition(fresh,changed);err==nil{t.Fatal("changed ownership accepted on resume")}
    if err:=verifyServerBaselinePartition(fresh,first);err!=nil{t.Fatalf("original witness mutated: %v",err)}
}
