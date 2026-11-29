// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package ntfs

import (
    "context"
    "errors"
)

// BackgroundIOGate is attached only to a ONE-SHOT root-evaluation context.
// Normal production NTFS observations and original USN capture are unaffected.
// The walker checks before directory reads and per-object opens; the content
// reader checks before EVERY 1-MiB hash chunk so a large file can yield too.
type backgroundIOGateContextKey struct{}

func WithBackgroundIOGate(ctx context.Context, gate func(context.Context)error)context.Context{
    if ctx==nil {ctx=context.Background()}
    return context.WithValue(ctx,backgroundIOGateContextKey{},gate)
}
func waitForBackgroundIO(ctx context.Context)error{
    if ctx==nil{return errors.New("background root evaluation needs context")}
    if err:=ctx.Err();err!=nil{return err}
    gate,ok:=ctx.Value(backgroundIOGateContextKey{}).(func(context.Context)error)
    if ok&&gate!=nil{
        if err:=gate(ctx);err!=nil{return err}
    }
    return ctx.Err()
}
