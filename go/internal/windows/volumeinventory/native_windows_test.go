// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package volumeinventory

import (
    "reflect"
    "testing"
    "unicode/utf16"
)

func TestParseVolumeMountPathsRetainsEveryAlias(t *testing.T){
    first:=utf16.Encode([]rune(`C:\`))
    second:=utf16.Encode([]rune(`C:\Mount\Data\`))
    value:=append(append(append(first,0),second...),0,0)
    want:=[]string{`C:\`,`C:\Mount\Data\`}
    got:=parseVolumeMountPaths(value)
    if !reflect.DeepEqual(got,want){t.Fatalf("mount aliases=%q expected=%q",got,want)}
}
func TestParseVolumeMountPathsEmpty(t *testing.T){
    if got:=parseVolumeMountPaths([]uint16{0,0});len(got)!=0{t.Fatalf("unexpected mount paths: %q",got)}
}
