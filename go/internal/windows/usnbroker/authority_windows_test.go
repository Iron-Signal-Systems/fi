// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usnbroker

import (
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
	"github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
)

func brokerHostTestSources(t *testing.T) []volumecoverage.Source {
	t.Helper()
	plan,err:=volumecoverage.Build([]volumecoverage.DiscoveredVolume{
		{
			Identity:records.VolumeIdentity{
				MethodVersion:"ntfs-volume/1",
				VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-555555555555}\`,
				VolumeSerial:"1",
			},
			FileSystem:"NTFS",Local:true,MountPaths:[]string{`C:\`},
		},
		{
			Identity:records.VolumeIdentity{
				MethodVersion:"ntfs-volume/1",
				VolumeGUID:`\\?\Volume{11111111-2222-3333-4444-666666666666}\`,
				VolumeSerial:"2",
			},
			FileSystem:"NTFS",Local:true,MountPaths:[]string{`G:\`},
		},
	})
	if err!=nil||len(plan.Sources)!=2 {t.Fatalf("host inventory: %+v %v",plan,err)}
	return plan.Sources
}

func TestFIv1BrokerUsesHostNTFSForRawUSNButOnlyGovernedRootsForObjects(t *testing.T) {
	roots:=[]string{`G:\FI-Test`}
	sources:=brokerHostTestSources(t)
	snapshot,err:=newAuthoritySnapshot(roots,sources)
	if err!=nil{t.Fatal(err)}
	roots[0]=`D:\Changed`
	sources[0].RepresentativeRoot=`D:\`
	if !snapshot.allowsGovernedRoot(`g:\fi-test\`){
		t.Fatal("G: governed root lost original service-start authority")
	}
	if snapshot.allowsGovernedRoot(`C:\Windows`){
		t.Fatal("server-wide NTFS source accidentally authorized ungoverned object read")
	}
	for _,path:=range []string{`C:\`,`C:\Windows`,`G:\FI-Test`} {
		ok,err:=snapshot.allowsVolume(path)
		if err!=nil||!ok{t.Fatalf("original raw USN host volume %q denied: allowed=%v err=%v",path,ok,err)}
	}
	for _,path:=range []string{`D:\`,`Z:\Data`} {
		ok,err:=snapshot.allowsVolume(path)
		if err!=nil||ok{t.Fatalf("uninventoried raw NTFS drive %q authorized: allowed=%v err=%v",path,ok,err)}
	}
}

func TestFIv1BrokerRejectsInventedOrUnmountedJournalAuthority(t *testing.T){
	sources:=brokerHostTestSources(t)
	for name,mutate:=range map[string]func([]volumecoverage.Source){
		"non-drive alias":func(v []volumecoverage.Source){v[0].RepresentativeRoot=`C:\Mount\Other\`},
		"conflicting native source":func(v []volumecoverage.Source){v[1].RepresentativeRoot=v[0].RepresentativeRoot},
		"missing volume authority":func(v []volumecoverage.Source){v[0].RepresentativeRoot=""},
		"forged source identity":func(v []volumecoverage.Source){v[0].CaptureScopeID="volume-forged"},
	}{
		t.Run(name,func(t *testing.T){
			cpy:=append([]volumecoverage.Source(nil),sources...)
			mutate(cpy)
			if _,err:=newAuthoritySnapshot([]string{`G:\FI-Test`},cpy);err==nil{
				t.Fatal("unverified NTFS raw broker source admitted")
			}
		})
	}
	if _,err:=newAuthoritySnapshot([]string{`D:\Other`},sources);err==nil{
		t.Fatal("governed root outside verified host inventory admitted")
	}
	if _,err:=newAuthoritySnapshot([]string{`G:\FI-Test`},nil);err==nil{
		t.Fatal("FI broker accepted no native host source authority")
	}
}
