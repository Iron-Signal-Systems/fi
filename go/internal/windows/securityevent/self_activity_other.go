// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build !windows

package securityevent

import (
 "context"
 "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func configuredSelfRead(context.Context,records.WindowsSecurityEventObservation)bool{return false}
