// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build !windows

package rooteval

import "os"

func openTaskSnapshot(path string)(*os.File,error){return os.Open(path)}
