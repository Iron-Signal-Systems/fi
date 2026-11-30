// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "errors"
    "io"
    "syscall"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/windows/usn"
)

func TestFIv1OnlyKnownNativeIOInterruptionsMayAutoRetry(t *testing.T){
    for _,tc:=range []struct {
        name string
        err error
        allowed bool
    }{
        {"busy helper pipe",syscall.Errno(231),true},
        {"missing helper pipe",syscall.Errno(2),true},
        {"broken pipe",syscall.Errno(109),true},
        {"timed out query",context.DeadlineExceeded,true},
        {"early pipe end",io.EOF,true},
        {"unexpected partial pipe read",io.ErrUnexpectedEOF,true},
        {"wrong journal identity",errors.New("different journal"),false},
        {"invalid raw NTFS buffer",usn.ErrMalformedUSNBuffer,false},
        {"unsupported raw USN version",usn.ErrUnsupportedUSNRecord,false},
        {"malformed source record",&records.ValidationError{Code:"Conflict",Field:"usn_read_batch"},false},
        {"access denied",syscall.Errno(5),false},
        {"unknown query failure",errors.New("unknown native failure"),false},
    }{
        t.Run(tc.name,func(t *testing.T){
            actual:=nativeUSNReadError("query",tc.err)
            if retryableUSNTransportError(tc.err)!=tc.allowed ||
                errors.Is(actual,errUSNTransientSourceRead)!=tc.allowed ||
                !errors.Is(actual,tc.err){
                t.Fatalf("wrong fail-closed source classification: error=%v allowed=%t wrapped=%v",tc.err,tc.allowed,actual)
            }
        })
    }
}
