// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package ntfs

import (
    "context"
    "errors"
    "syscall"
)

// BaselineObserver owns a proved NTFS root handle for one sequential worker.
// This is not a shared mutable root handle across workers. Every individual
// observation still performs all original object, content, root namespace and
// post-hash revalidations. Closing the observer closes the persistent handle.
type BaselineObserver struct {
    root governedRootContext
    readSACL SACLDescriptorReader
    closed bool
}

// OpenBaselineObserver establishes the governed source once per worker.
// A fresh worker must independently prove its own root volume and identity.
func OpenBaselineObserver(ctx context.Context,scope,root string,
    readSACL SACLDescriptorReader)(*BaselineObserver,error){
    if err:=validateContext(ctx);err!=nil{return nil,err}
    if scope==""||readSACL==nil{return nil,errors.New("baseline observer requires scoped SACL authority")}
    rootUnits,err:=syscall.UTF16FromString(root)
    if err!=nil{return nil,err}
    path:=rootUnits[:len(rootUnits)-1]
    if err:=validateLocalAbsolutePath(path);err!=nil{return nil,err}
    opened,err:=openGovernedRoot(scope,path)
    if err!=nil{return nil,err}
    return &BaselineObserver{root:opened,readSACL:readSACL},nil
}

// Observe owns the complete observe -> hash -> verify operation for the file.
// Each result is a fully validated NTFS Observation, never unverified fragments.
// The coordinator, not the worker, owns spool publication and durable cursors.
func (worker *BaselineObserver) Observe(ctx context.Context,path string)(Observation,error){
    if worker==nil||worker.closed{return Observation{},errors.New("baseline observer is closed")}
    if err:=validateContext(ctx);err!=nil{return Observation{},err}
    units,err:=syscall.UTF16FromString(path)
    if err!=nil{return Observation{},err}
    target:=units[:len(units)-1]
    if err:=validateLocalAbsolutePath(target);err!=nil{return Observation{},err}
    handle,err:=openPath(nulTerminate(target))
    if err!=nil{return Observation{},&Error{Stage:StageOpen,Op:"CreateFileW",Err:err}}
    defer syscall.CloseHandle(handle)
    return collectOpenedTargetWithContentHashesAndSACLReader(
        ctx,worker.root,CollectionEntryPath,target,handle,nil,worker.readSACL)
}

func (worker *BaselineObserver) Close()error{
    if worker==nil||worker.closed{return nil}
    worker.closed=true
    return syscall.CloseHandle(worker.root.handle)
}

// DefaultBaselineSACLReader uses FI's existing privileged broker boundary.
// A governed-root baseline must never request the independent server-volume
// SACL authority or use a substitute unprivileged/empty descriptor.
func DefaultBaselineSACLReader(ctx context.Context,root string,
    ref uint64,sequence uint16)([]byte,error){
    return defaultSACLDescriptorReader(ctx,root,ref,sequence)
}
