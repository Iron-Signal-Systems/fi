// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build !windows

package filewitness

import "os"

// Non-Windows stat already returns eager device/inode identity.
func Lstat(path string)(os.FileInfo,error){return os.Lstat(path)}
