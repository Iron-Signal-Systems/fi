// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestIndependentInstallPlanExactParentsAndLeaves(t *testing.T){
	l,err:=NewIndependentWindowsLayout(`C:\FI\custody`)
	if err!=nil{t.Fatal(err)}
	s:=independentACLFixture()
	objects,err:=IndependentInstallPlan(l,s)
	if err!=nil{t.Fatal(err)}
	if len(objects)!=29{t.Fatalf("expected exact 29 native objects, got %d",len(objects))}
	seen:=map[string]bool{}
	for i,o:=range objects{
		if _,err:=windows.SecurityDescriptorFromString(o.SDDL);err!=nil{t.Fatal(err)}
		if (o.ParentRole=="")== (o.LeafRole==""){t.Fatal("ambiguous role")}
		if i==0{
			if o.Path!=l.Root()||o.ParentRole!=ACLAnchorParent{t.Fatal("anchor must come first")}
		}else if !seen[strings.ToLower(filepath.Dir(o.Path))]{t.Fatalf("parent not established before %s",o.Path)}
		if seen[strings.ToLower(o.Path)]{t.Fatal("duplicate path")}
		seen[strings.ToLower(o.Path)]=true
		if o.Directory==(o.LeafRole==ACLPublicationLock){t.Fatal("wrong object type")}
	}
	bad:=s;bad.Sender=bad.USN
	if _,err:=IndependentInstallPlan(l,bad);err==nil{t.Fatal("shared SID accepted")}
}
