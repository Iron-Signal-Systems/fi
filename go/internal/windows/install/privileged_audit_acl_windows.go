// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import "github.com/Iron-Signal-Systems/fi/go/internal/windows/privilegedaudit"

const privilegedAuditDirectoryACLLabel="FI privileged USN SACL audit directory"

func privilegedAuditDirectoryTarget()string{
 dir,err:=privilegedaudit.Directory()
 if err!=nil{return ""}
 return dir
}
