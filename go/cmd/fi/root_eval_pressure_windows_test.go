// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package main
import("context";"errors";"strings";"testing";"time")
func TestBaselinePressurePrioritizesProductionFileServer(t *testing.T){
 for _,v:=range []struct{p rootPressure;want rootPressureState}{
  {rootPressure{},rootPressureIdle},
  {rootPressure{SMBBytesPerSecond:400*1024},rootPressureThrottle},
  {rootPressure{SMBBytesPerSecond:100*1024*1024},rootPressurePause},
  {rootPressure{DiskLatencySeconds:.055},rootPressurePause},
  {rootPressure{CPUPercent:70},rootPressureThrottle},
  {rootPressure{CPUPercent:92},rootPressurePause},
  {rootPressure{DiskQueue:4},rootPressurePause},
 }{
  if got:=classifyRootPressure(v.p);got!=v.want{t.Errorf("pressure=%+v got=%v want=%v",v.p,got,v.want)}
 }
}
type testPressureProbe struct{err error;p rootPressure}
func (p testPressureProbe) Sample()(rootPressure,error){return p.p,p.err}
func TestBaselinePressureFailsSafeWhenSensorsUnavailable(t *testing.T){
 gate:=newRootEvaluationGate(testPressureProbe{err:errors.New("SMB measurements unavailable")})
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Millisecond)
 defer cancel()
 if err:=gate.BeforeIO(ctx);!errors.Is(err,context.DeadlineExceeded){
  t.Fatalf("unmeasured load was treated as idle: %v",err)
 }
}
func TestIdleServerGateAllowsEvaluation(t *testing.T){
 gate:=newRootEvaluationGate(testPressureProbe{})
 if err:=gate.BeforeIO(context.Background());err!=nil{t.Fatal(err)}
}

func TestMountedServerNTFSVolumeNeverMeasuresHostingDriveAsIdle(t *testing.T){
 tests:=[]struct{root string;serverVolumeRoot bool;want string}{
  {`G:\`,true,`\LogicalDisk(G:)\`},
  {`G:\FI-Test`,false,`\LogicalDisk(G:)\`},
  {`C:\Mount\OtherVolume\`,true,`\PhysicalDisk(_Total)\`},
  {`D:\Subfolder\`,true,`\PhysicalDisk(_Total)\`},
 }
 for _,tt:=range tests{
  got,err:=baselineDiskCounterPrefix(tt.root,tt.serverVolumeRoot)
  if err!=nil||got!=tt.want{t.Fatalf("%q server=%t measured=%q want=%q err=%v",
   tt.root,tt.serverVolumeRoot,got,tt.want,err)}
 }
 for _,bad:=range []string{`\\server\share\`,`not-an-absolute-drive`,`Z:relative`} {
  if _,err:=baselineDiskCounterPrefix(bad,true);err==nil{
   t.Fatalf("nonlocal/relative source %q could produce fabricated load evidence",bad)
  }
 }
}

// FI evidence queues must not be traversed by server-wide baseline; the
// original NTFS journal stream still records changes in those namespaces.
func TestServerBaselineFIInternalNamespaceIsExplicitAndBounded(t *testing.T){
 excluded:=[]string{`C:\ProgramData\FI\state`,`C:\ProgramData\FI\spool`,
  `C:\ProgramData\FI\usn-capture`}
 for _,path:=range []string{
  `C:\ProgramData\FI\state`,
  `C:\ProgramData\FI\STATE\server-baselines\volume-a\runs\x\tasks.jsonl`,
  `C:\ProgramData\FI\spool\batch.manifest.json`,
  `C:\ProgramData\FI\usn-capture\volume-a\capture.json`,
 }{
  if !baselineInternalNamespace(path,excluded){
   t.Fatalf("FI self-generated namespace %q not identified",path)
  }
 }
 for _,path:=range []string{
  `C:\ProgramData\FI\state-other\file.txt`,
  `C:\ProgramData\FI\install\install.log`,
  `G:\FI-Test\ordinary.txt`,
  `C:\ProgramData\FI\spoolful\ordinary.txt`,
 }{
  if baselineInternalNamespace(path,excluded){
    t.Fatalf("ordinary file %q was mistakenly declared FI-internal",path)
  }
 }
}

func TestBaselineThrottleIsPacedByTimeNotNestedIOCalls(t *testing.T){
    start:=time.Date(2026,time.December,1,12,0,0,0,time.UTC)
    if !baselineThrottleYieldDue(start,time.Time{}){t.Fatal("first throttle must yield")}
    for _,elapsed:=range []time.Duration{0,time.Millisecond,20*time.Millisecond,99*time.Millisecond}{
        if baselineThrottleYieldDue(start.Add(elapsed),start){
            t.Fatalf("nested I/O requested repeated yield after %s",elapsed)
        }
    }
    if !baselineThrottleYieldDue(start.Add(100*time.Millisecond),start){
        t.Fatal("new throttle window must yield")
    }
}
func TestBaselineInvalidPressureSensorsFailClosedAfterBoundedWait(t *testing.T){
    problem:=errors.New("G: performance counter unavailable")
    gate:=newRootEvaluationGate(testPressureProbe{err:problem})
    // Reproduce a child whose pressure counter has failed continuously;
    // do not require sleeping 30 seconds in the unit test.
    gate.firstSensorFailure=time.Now().Add(-baselinePressureSensorFailureLimit-time.Second)
    err:=gate.BeforeIO(context.Background())
    if err==nil||!errors.Is(err,problem)||
        !strings.Contains(err.Error(),"durable checkpoint retained"){
        t.Fatalf("sustained pressure failure was swallowed: %v",err)
    }
}
func TestBaselineRecoveredPressureSensorClearsFailure(t *testing.T){
    gate:=newRootEvaluationGate(testPressureProbe{})
    gate.firstSensorFailure=time.Now().Add(-baselinePressureSensorFailureLimit-time.Second)
    if err:=gate.BeforeIO(context.Background());err!=nil{t.Fatal(err)}
    if !gate.firstSensorFailure.IsZero(){
        t.Fatal("recovered pressure sensor must clear prior failure")
    }
}
