// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package usncapture

import (
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "os"
    "path/filepath"
    "strings"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func fixtureFirstReleaseSenderNativeReady(t *testing.T)(string,string,firstReleaseSenderNativeSeed){
    t.Helper()
    root,dir,witness:=verifiedBootstrapActivationFixture(t)
    if err:=os.WriteFile(filepath.Join(root,VerifiedVolumeBootstrapFile),witness,0600);err!=nil{t.Fatal(err)}
    original,err:=readCursor(filepath.Join(dir,captureName))
    if err!=nil{t.Fatal(err)}
    snapshot,err:=json.Marshal(struct{
        Volume records.VolumeIdentity
        Root records.NTFSObjectIdentity
        Directories []struct{}
        Tainted []records.NTFSObjectIdentity
    }{
        Volume:original.VolumeIdentity,
        Root:records.NTFSObjectIdentity{
            MethodVersion:"ntfs-file-id/1",
            FileReferenceNumber:"5",SequenceNumber:"1",
        },
    })
    if err!=nil{t.Fatal(err)}
    seed:=firstReleaseSenderNativeSeed{
        Version:"fi-native-source-seed/1",
        CaptureScopeID:original.ScopeID,
        JournalID:original.JournalID,NextUSN:original.NextUSN,
        VolumeIdentity:original.VolumeIdentity,
        NativeDirectorySnapshot:snapshot,
        ProtectedDACLHashes:[]string{
            strings.Repeat("a",64),strings.Repeat("b",64),
            strings.Repeat("c",64),strings.Repeat("d",64),
            strings.Repeat("e",64),
        },
    }
    raw,err:=json.Marshal(seed)
    if err!=nil{t.Fatal(err)}
    sum:=sha256.Sum256(raw)
    seed.WitnessSHA256=hex.EncodeToString(sum[:])
    if err:=InitializeCustodyAnchor(dir,original,snapshot,seed.WitnessSHA256);err!=nil{t.Fatal(err)}
    encoded,err:=json.Marshal(seed)
    if err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(filepath.Join(dir,firstReleaseNativeSeedFile),encoded,0600);err!=nil{t.Fatal(err)}
    return root,dir,seed
}

func TestFirstReleaseSenderNeedsExactOriginalNativeC1Custody(t *testing.T){
    root,dir,seed:=fixtureFirstReleaseSenderNativeReady(t)
    if err:=VerifyFirstReleaseNativeSenderReady(root,seed.VolumeIdentity.VolumeGUID);err!=nil{
        t.Fatal(err)
    }
    if err:=VerifyFirstReleaseNativeSenderReady(root,`\\?\Volume{99999999-2222-3333-4444-555555555555}\`);err==nil{
        t.Fatal("FISender accepted foreign NTFS custody volume")
    }
    path:=filepath.Join(dir,firstReleaseNativeSeedFile)
    if err:=os.Remove(path);err!=nil{t.Fatal(err)}
    if err:=VerifyFirstReleaseNativeSenderReady(root,seed.VolumeIdentity.VolumeGUID);err==nil{
        t.Fatal("FISender started with no native protected custody seed")
    }
}

func TestFirstReleaseSenderRejectsEditedNativeSeedAndSecondProductVersion(t *testing.T){
    for _,mode:=range []string{"tampered-native-ACL","unreleased-v2"}{
        t.Run(mode,func(t *testing.T){
            root,dir,seed:=fixtureFirstReleaseSenderNativeReady(t)
            switch mode{
            case "tampered-native-ACL":
                seed.ProtectedDACLHashes[0]=strings.Repeat("f",64)
            case "unreleased-v2":
                seed.Version="fi-native-source-seed/2"
            }
            updated,err:=json.Marshal(seed)
            if err!=nil{t.Fatal(err)}
            if err:=os.WriteFile(filepath.Join(dir,firstReleaseNativeSeedFile),updated,0600);err!=nil{t.Fatal(err)}
            if err:=VerifyFirstReleaseNativeSenderReady(root,seed.VolumeIdentity.VolumeGUID);err==nil{
                t.Fatal("FISender admitted tampered original source or fabricated release version")
            }
        })
    }
}
