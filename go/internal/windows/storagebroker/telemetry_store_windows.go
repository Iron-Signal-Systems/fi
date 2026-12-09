// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import(
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/capturecapacity"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
 "github.com/Iron-Signal-Systems/fi/go/internal/telemetrybackend"
)

// OpenTelemetryPublisherStore binds only the already admitted sender
// metadata root. It neither starts a publisher nor grants telemetry
// record delivery. The approved peer and dedicated publication route
// must be admitted separately before AdvanceWindowsPublisher is called.
func(s *SenderRuntime) OpenTelemetryPublisherStore(c StartupConfig,service string)(*telemetrybackend.AccountedWindowsPublisherStore,error){
 if s==nil||s.session==nil||s.StateCapacity==nil||s.session.client==nil||s.StateCapacity.client!=s.session.client||s.State.Spec.Path!=c.Placement.Anchor||s.StateCapacity.root!=strings.ToLower(s.State.Identity.FinalPath)||c.SourceID==""{return nil,ficustody.ErrAccountingAccess}
 cap:=s.StateCapacity
 return telemetrybackend.NewAccountedWindowsPublisherStore(c.SourceID,service,capturecapacity.Authority{Reserve:cap.Reserve,Poison:cap.Poison},func(fn func(string)error)error{
  return ficustody.WithPinnedSenderTelemetryState(c.Placement,c.Writers,s.State,fn)
 })
}
