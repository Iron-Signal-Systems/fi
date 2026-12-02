// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package main

import (
 "context"
 "github.com/Iron-Signal-Systems/fi/go/internal/adaptivework"
)

// One controller for the entire USN producer, never one per physical
// volume. Independent capture lanes remain continuous; native CPU
// scheduling covers them as well as projection, verification and spool.
type usnAdaptiveAdmission struct{
 controller *adaptivework.Controller
 sample adaptivework.Sample
}
type usnAdaptiveKey struct{}

func usnAdmissionFromContext(ctx context.Context)*usnAdaptiveAdmission{
 a,_:=ctx.Value(usnAdaptiveKey{}).(*usnAdaptiveAdmission)
 return a
}
