// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/config"
    "github.com/Iron-Signal-Systems/fi/go/internal/records"
    "github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
)

func fixtureFirstReleaseNativeBootstrap(t *testing.T)(
    config.Config,[]serviceUSNVolumeCapture,string,firstReleaseNativeBootstrapReaders,
){
    t.Helper()
    root:=t.TempDir()
    volumes:=filepath.Join(root,"volumes")
    spool:=filepath.Join(root,"spool")
    state:=filepath.Join(root,"state")
    for _,dir:=range []string{volumes,spool,state}{
        if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
    }
    value:=config.Config{
        VersionID:config.Version11,
        Collector:config.CollectorSettings{
            USNMode:"volume-source-v1",
            USNCaptureEvery:100*time.Millisecond,
            USNObservationEvery:time.Second,
            USNObservationMaxObjectsPerSegment:100,
            USNCaptureMaxBytes:1<<30,
            USNCaptureMinFreeBytes:1<<20,
        },
        Storage:config.StorageSettings{
            CustodyRoot:root,USNCaptureDir:volumes,
            SpoolDir:spool,StageDir:filepath.Join(root,"stage"),
            StateDir:state,
        },
        GovernedRoots:[]string{`G:\FI-Test`},
    }
    seed,c:=exampleNativeV2Marker(t)
    g:=serviceUSNVolumeCapture{
        RepresentativeRoot:`G:\`,GovernedRoots:[]string{`G:\FI-Test`},
        JournalID:"30",VolumeIdentity:records.VolumeIdentity{
            MethodVersion:"ntfs-volume/1",
            VolumeGUID:`\\?\Volume{99999999-2222-3333-4444-555555555555}\`,
            VolumeSerial:"9",
        },
    }
    gScope,err:=usncapture.VolumeCaptureScopeID(g.VolumeIdentity)
    if err!=nil{t.Fatal(err)}
    g.CaptureScopeID=gScope
    groups:=[]serviceUSNVolumeCapture{c,g}
    journal:=func(scope string)records.USNJournalState{
        var group serviceUSNVolumeCapture
        for _,item:=range groups{if item.CaptureScopeID==scope{group=item}}
        return records.USNJournalState{
            ObservedAt:"2026-11-29T22:40:00.000000000Z",
            CollectionMethod:"WindowsNTFSUSNJournalV0",
            ScopeID:scope,JournalID:group.JournalID,
            VolumeIdentity:group.VolumeIdentity,
            FirstUSN:"50",NextUSN:"100",LowestValidUSN:"0",
            MaxUSN:"999999",MaximumSize:"4294967296",AllocationDelta:"1073741824",
        }
    }
    readers:=firstReleaseNativeBootstrapReaders{
        Anchor:func(_ context.Context,scope,path string)(
            records.USNJournalState,records.NTFSObjectIdentity,error,
        ){
            owner:=c.CaptureScopeID
            if strings.HasPrefix(strings.ToUpper(path),`G:\`){owner=gScope}
            source:=journal(owner)
            source.ScopeID=scope
            id:="1"
            if strings.EqualFold(path,`G:\`){id="8"}
            if strings.EqualFold(path,`G:\FI-Test`){id="9"}
            return source,deferredWindowsIdentity(id),nil
        },
        Seed:func(_ context.Context,_ config.Config,group serviceUSNVolumeCapture)(nativeV2Seed,error){
            if group.CaptureScopeID!=c.CaptureScopeID{
                t.Fatal("native FI protected seed requested on unfiltered G: journal")
            }
            return seed,nil
        },
        Query:func(_ context.Context,scope,_ string)(records.USNJournalState,error){
            return journal(scope),nil
        },
    }
    return value,groups,c.VolumeIdentity.VolumeGUID,readers
}

func TestFirstReleaseNativeBootstrapCommitsProtectedOriginalCAndUnfilteredG(t *testing.T){
    value,groups,custody,readers:=fixtureFirstReleaseNativeBootstrap(t)
    result,err:=initializeNativeFirstReleaseSourcesWithReaders(
        context.Background(),value,groups,custody,readers)
    if err!=nil{t.Fatal(err)}
    if result.Status!="SourceAnchorsInitialized"||len(result.Volumes)!=2{
        t.Fatalf("first-release FI original sources not established: %+v",result)
    }
    witness,err:=loadVolumeBootstrapWitness(value.Storage.USNCaptureDir)
    if err!=nil||len(witness.Volumes)!=2{t.Fatalf("original C/G witness: %v",err)}
    cDir:=filepath.Join(value.Storage.USNCaptureDir,groups[0].CaptureScopeID)
    gDir:=filepath.Join(value.Storage.USNCaptureDir,groups[1].CaptureScopeID)
    if _,err:=os.Stat(filepath.Join(cDir,nativeV2SeedFilename));err!=nil{
        t.Fatalf("FI protected C: source has no original native seed: %v",err)
    }
    if _,err:=os.Stat(filepath.Join(gDir,nativeV2SeedFilename));!os.IsNotExist(err){
        t.Fatalf("unfiltered G: source unexpectedly owns FI protected native seed: %v",err)
    }
    for _,dir:=range []string{cDir,gDir}{
        store,err:=usncapture.Open(dir,value.Collector.USNCaptureMaxBytes)
        if err!=nil{t.Fatal(err)}
        if store.CaptureCursor().NextUSN!="100"||store.ProcessingCursor().NextUSN!="100"{
            t.Fatal("native bootstrap invented or advanced an original cursor")
        }
    }
    // No second first-start may reset original journals or overwrite
    // an immutable C: native custody source anchor.
    if _,err:=initializeNativeFirstReleaseSourcesWithReaders(
        context.Background(),value,groups,custody,readers);err==nil{
        t.Fatal("original native C/G journal custody was silently reinitialized")
    }
}
func TestFirstReleaseNativeBootstrapAbortsBeforeFirstWriteOnSourceDrift(t *testing.T){
    value,groups,custody,readers:=fixtureFirstReleaseNativeBootstrap(t)
    originalQuery:=readers.Query
    counts:=map[string]int{}
    readers.Query=func(ctx context.Context,scope,root string)(records.USNJournalState,error){
        state,err:=originalQuery(ctx,scope,root)
        counts[scope]++
        if scope==groups[1].CaptureScopeID&&counts[scope]==2{
            state.NextUSN="101"
        }
        return state,err
    }
    if _,err:=initializeNativeFirstReleaseSourcesWithReaders(
        context.Background(),value,groups,custody,readers);err==nil{
        t.Fatal("FI first-release published a manufactured original G: source")
    }
    entries,err:=os.ReadDir(value.Storage.USNCaptureDir)
    if err!=nil{t.Fatal(err)}
    if len(entries)!=0{
        t.Fatalf("FI source drift created partial origin cursors before preflight: %+v",entries)
    }
}
func TestFirstReleaseNativeBootstrapRejectsMissingProtectedNativeWitness(t *testing.T){
    value,groups,custody,readers:=fixtureFirstReleaseNativeBootstrap(t)
    native:=readers.Seed
    readers.Seed=func(ctx context.Context,v config.Config,g serviceUSNVolumeCapture)(nativeV2Seed,error){
        seed,err:=native(ctx,v,g)
        seed.ProtectedDACLHashes[2]=""
        return seed,err
    }
    if _,err:=initializeNativeFirstReleaseSourcesWithReaders(
        context.Background(),value,groups,custody,readers);err==nil{
        t.Fatal("FI v1 first-start trusted native custody without protected ACL")
    }
    entries,err:=os.ReadDir(value.Storage.USNCaptureDir)
    if err!=nil{t.Fatal(err)}
    if len(entries)!=0{t.Fatal("rejected native seed still mutated original source custody")}
}
