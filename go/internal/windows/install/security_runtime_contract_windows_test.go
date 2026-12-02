// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package install

import "testing"

func TestSecurityFinalRuntimeContract(t *testing.T){
 order:=requiredFIServiceStabilityOrder(true,true)
 if len(order)!=9{t.Fatalf("wrong four-producer stability inventory: %v",order)}
 if len(requiredFIServiceStabilityOrder(true))!=8{t.Fatal("legacy stability inventory changed")}
 image,ok:=expectedFIServiceExecutablePath("FISecurityEngine")
 if !ok||image!=finalFIServiceImage["FISecurityEngine"]{t.Fatal("Security image authority differs")}
 path,err:=fiServiceBinaryPathForExecutable("FISecurityEngine",image)
 if err!=nil||path!=`"C:\Program Files\FI\fi-collector.exe" -security-engine-service`{t.Fatalf("Security SCM path %s %v",path,err)}
}
