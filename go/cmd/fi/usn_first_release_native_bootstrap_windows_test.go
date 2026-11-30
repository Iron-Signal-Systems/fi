// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
    "context"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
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
func TestFirstReleaseNativeBootstrapAllowsJournalHeadGrowthWithoutRebasingCursor(t *testing.T){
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
        context.Background(),value,groups,custody,readers);err!=nil{
        t.Fatalf("NTFS journal head advancement blocked source initialization: %v",err)
    }
    store,err:=usncapture.Open(filepath.Join(value.Storage.USNCaptureDir,groups[1].CaptureScopeID),value.Collector.USNCaptureMaxBytes)
    if err!=nil{t.Fatal(err)}
    if got:=store.CaptureCursor().NextUSN;got!="100"{
        t.Fatalf("FI skipped live journal interval instead of retaining initial monitoring cursor: %s",got)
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


func TestFirstReleaseNativeBootstrapFailsBeforeWriteWhenSourceStartAgesOut(t *testing.T){
    value,groups,custody,readers:=fixtureFirstReleaseNativeBootstrap(t)
    original:=readers.Query
    count:=0
    readers.Query=func(ctx context.Context,scope,path string)(records.USNJournalState,error){
        current,err:=original(ctx,scope,path)
        if scope==groups[1].CaptureScopeID{
            count++
            if count==2{current.FirstUSN="101";current.NextUSN="120"}
        }
        return current,err
    }
    if _,err:=initializeNativeFirstReleaseSourcesWithReaders(context.Background(),value,groups,custody,readers);err==nil{
        t.Fatal("FI accepted a source monitoring USN already outside the retained journal")
    }
    entries,err:=os.ReadDir(value.Storage.USNCaptureDir)
    if err!=nil{t.Fatal(err)}
    if len(entries)!=0{t.Fatalf("failed identity proof wrote partial USN custody: %+v",entries)}
}

func TestFirstReleaseNativeBootstrapAnchorsAfterRootIdentityInspection(t *testing.T){
    value,groups,custody,readers:=fixtureFirstReleaseNativeBootstrap(t)
    original:=readers.Query
    count:=0
    readers.Query=func(ctx context.Context,scope,path string)(records.USNJournalState,error){
        current,err:=original(ctx,scope,path)
        if scope==groups[1].CaptureScopeID {
            count++
            if count==1 {current.NextUSN="125"}else{current.NextUSN="130"}
        }
        return current,err
    }
    if _,err:=initializeNativeFirstReleaseSourcesWithReaders(context.Background(),value,groups,custody,readers);err!=nil{
        t.Fatal(err)
    }
    store,err:=usncapture.Open(filepath.Join(value.Storage.USNCaptureDir,groups[1].CaptureScopeID),value.Collector.USNCaptureMaxBytes)
    if err!=nil{t.Fatal(err)}
    if got:=store.CaptureCursor().NextUSN;got!="125" {
        t.Fatalf("FI native start was not the post-identity head: %s",got)
    }
}

func TestFIv1BootstrapJournalRetainsOriginalMonitoringBoundary(t *testing.T){
    _,groups,_,readers:=fixtureFirstReleaseNativeBootstrap(t)
    group:=groups[0]
    for name,change:=range map[string]func(*records.USNJournalState){
        "journal ID replaced":func(s *records.USNJournalState){s.JournalID="991"},
        "regressed head":func(s *records.USNJournalState){s.NextUSN="99"},
        "journal wrapped":func(s *records.USNJournalState){s.FirstUSN="101";s.NextUSN="120"},
    } {
        t.Run(name,func(t *testing.T){
            value,err:=readers.Query(context.Background(),group.CaptureScopeID,group.RepresentativeRoot)
            if err!=nil{t.Fatal(err)}
            change(&value)
            if err:=verifyBootstrapJournalRetainsUSN(group,"100",value);err==nil{
                t.Fatal("FI admitted incompatible journal identity or lost monitoring interval")
            }
        })
    }
}


func TestFIv1ProtectedCStartIsExactPostNativeSeedJournalHead(t *testing.T) {
    value,groups,custody,readers:=fixtureFirstReleaseNativeBootstrap(t)
    native:=readers.Seed
    readers.Seed=func(ctx context.Context,settings config.Config,group serviceUSNVolumeCapture)(nativeV2Seed,error){
        seed,err:=native(ctx,settings,group)
        if err!=nil{return seed,err}
        // The native protected FILE_ID + DACL inspection completed on a
        // busy C: journal AFTER the original physical root was inspected.
        seed.NextUSN="120"
        seed.WitnessSHA256=""
        data,err:=json.Marshal(seed)
        if err!=nil{return seed,err}
        hash:=sha256.Sum256(data)
        seed.WitnessSHA256=hex.EncodeToString(hash[:])
        return seed,nil
    }
    initialQuery:=readers.Query
    readers.Query=func(ctx context.Context,scope,path string)(records.USNJournalState,error){
        state,err:=initialQuery(ctx,scope,path)
        if scope==groups[0].CaptureScopeID{state.NextUSN="125"}
        return state,err
    }
    if _,err:=initializeNativeFirstReleaseSourcesWithReaders(context.Background(),value,groups,custody,readers);err!=nil{
        t.Fatalf("active C: native seed rejected after journal growth: %v",err)
    }
    store,err:=usncapture.Open(filepath.Join(value.Storage.USNCaptureDir,groups[0].CaptureScopeID),value.Collector.USNCaptureMaxBytes)
    if err!=nil{t.Fatal(err)}
    if got:=store.CaptureCursor().NextUSN;got!="120"{
        t.Fatalf("native C: custody source skipped signed post-inspection USNs: got=%s want=120",got)
    }
    nativeSeed,err:=loadNativeV2SourceSeed(filepath.Join(value.Storage.USNCaptureDir,groups[0].CaptureScopeID),groups[0])
    if err!=nil{t.Fatal(err)}
    if nativeSeed.NextUSN!="120"||nativeSeed.WitnessSHA256==""{
        t.Fatal("FI lost exact protected C: post-inspection source witness")
    }
}

func TestFIv1RejectsProtectedCustodySeedOlderThanPhysicalSource(t *testing.T){
    value,groups,custody,readers:=fixtureFirstReleaseNativeBootstrap(t)
    original:=readers.Seed
    readers.Seed=func(ctx context.Context,settings config.Config,group serviceUSNVolumeCapture)(nativeV2Seed,error){
        seed,err:=original(ctx,settings,group)
        if err!=nil{return seed,err}
        seed.NextUSN="90"
        seed.WitnessSHA256=""
        encoded,err:=json.Marshal(seed)
        if err!=nil{return seed,err}
        digest:=sha256.Sum256(encoded)
        seed.WitnessSHA256=hex.EncodeToString(digest[:])
        return seed,nil
    }
    if _,err:=initializeNativeFirstReleaseSourcesWithReaders(context.Background(),value,groups,custody,readers);err==nil{
        t.Fatal("FI incorrectly accepted C: custody state older than observed physical source")
    }
    entries,err:=os.ReadDir(value.Storage.USNCaptureDir)
    if err!=nil{t.Fatal(err)}
    if len(entries)!=0{t.Fatalf("FI wrote original source state after rejecting stale custody seed: %+v",entries)}
}
