// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package install

import(
 "os"
 "path/filepath"
 "testing"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/securitycapture"
)

func TestFreshSecurityAnchorRejectsMissingForeignOrUsedSource(t *testing.T){
 layout,err:=ficustody.NewFourProducerWindowsLayout(filepath.Join(t.TempDir(),"custody"))
 if err!=nil{t.Fatal(err)}
 lane,err:=layout.Producer(ficustody.SecurityProducer)
 if err!=nil{t.Fatal(err)}
 if err:=os.MkdirAll(lane.Capture,0700);err!=nil{t.Fatal(err)}
 if err:=verifyFreshSecurityCaptureAnchor(layout,"source");err==nil{t.Fatal("accepted missing anchor")}
 if _,err:=securitycapture.Open(lane.Capture,securitycapture.NewAnchor("source","",true),securitycapture.MaxSegmentBytes);err!=nil{t.Fatal(err)}
 if err:=verifyFreshSecurityCaptureAnchor(layout,"source");err!=nil{t.Fatal(err)}
 if err:=verifyFreshSecurityCaptureAnchor(layout,"other");err==nil{t.Fatal("accepted foreign source")}
 if err:=os.WriteFile(filepath.Join(lane.Capture,"unexpected"),[]byte("fixture"),0600);err!=nil{t.Fatal(err)}
 if err:=verifyFreshSecurityCaptureAnchor(layout,"source");err==nil{t.Fatal("accepted nonfresh source")}
}
