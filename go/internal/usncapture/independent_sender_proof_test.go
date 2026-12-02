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
)

func TestIndependentSenderAttestationDoesNotReadRawQueue(t *testing.T){
 root,dir,seed:=fixtureFirstReleaseSenderNativeReady(t)
 anchorHash:=strings.Repeat("a",64)
 seed.Version=IndependentNativeSeedVersion
 seed.ProtectedDACLHashes=make([]string,29)
 for i:=range seed.ProtectedDACLHashes{seed.ProtectedDACLHashes[i]=anchorHash}
 seed.WitnessSHA256=""
 raw,err:=json.Marshal(seed)
 if err!=nil{t.Fatal(err)}
 sum:=sha256.Sum256(raw)
 seed.WitnessSHA256=hex.EncodeToString(sum[:])
 original,err:=readCursor(filepath.Join(dir,captureName))
 if err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(dir,custodyAnchorFile));err!=nil{t.Fatal(err)}
 if err:=InitializeCustodyAnchor(dir,original,seed.NativeDirectorySnapshot,seed.WitnessSHA256);err!=nil{t.Fatal(err)}
 raw,err=json.Marshal(seed)
 if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,firstReleaseNativeSeedFile),raw,0600);err!=nil{t.Fatal(err)}
 path:=filepath.Join(t.TempDir(),IndependentSenderProofName)
 guid:=seed.VolumeIdentity.VolumeGUID
 if err:=VerifyFirstReleaseNativeSenderReady(root,guid);err==nil{t.Fatal("independent seed admitted by legacy sender")}
 if err:=PublishIndependentSenderProof(path,root,guid,anchorHash);err!=nil{t.Fatal(err)}
 if err:=PublishIndependentSenderProof(path,root,guid,anchorHash);err!=nil{t.Fatal(err)}
 // Deliberately give the verifier a nonexistent original capture root.
 // Only relative proof member names can be used, never a disk read.
 absent:=filepath.Join(t.TempDir(),"unavailable-raw-capture")
 if err:=VerifyIndependentSenderReady(path,absent,guid,anchorHash);err!=nil{t.Fatal(err)}
 if err:=VerifyIndependentSenderReady(path,absent,guid,strings.Repeat("b",64));err==nil{t.Fatal("foreign anchor accepted")}
 proofRaw,err:=os.ReadFile(path)
 if err!=nil{t.Fatal(err)}
 var proof independentSenderProof
 if err:=json.Unmarshal(proofRaw,&proof);err!=nil{t.Fatal(err)}
 proof.Files["foreign.json"]=[]byte("{}")
 changed,err:=json.Marshal(proof)
 if err!=nil{t.Fatal(err)}
 if err:=verifyIndependentSenderProof(changed,absent,guid,anchorHash);err==nil{t.Fatal("unreviewed member accepted")}
 delete(proof.Files,"foreign.json")
 delete(proof.Files,VerifiedVolumeBootstrapFile)
 changed,err=json.Marshal(proof)
 if err!=nil{t.Fatal(err)}
 if err:=verifyIndependentSenderProof(changed,absent,guid,anchorHash);err==nil{t.Fatal("missing original source proof accepted")}
}
