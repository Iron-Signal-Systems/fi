// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build !windows

package rooteval

import "os"

func replaceProgressFile(from, to string) error { return os.Rename(from, to) }
