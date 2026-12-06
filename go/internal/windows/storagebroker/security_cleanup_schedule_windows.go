// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package storagebroker

import (
 "time"

 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

const (
 securityContinuityRecheck=time.Minute
 securityCleanupActivePoll=250*time.Millisecond
 securityCleanupIdlePoll=time.Second
)

type securityContinuitySchedule struct{last time.Time}

// Rate-limit only routine low-occupancy measurement. At 75% logical
// occupancy or above, every ordinary raw-cleanup pass is eligible to
// measure. A poisoned or malformed ledger is never treated as idle.
func(s securityContinuitySchedule)due(now time.Time,u ficustody.StorageUsage)(bool,error){
 if u.Poisoned{return false,ficustody.ErrStorageAccountingPoisoned}
 if u.LimitBytes==0||now.IsZero(){return false,ficustody.ErrAccountingAccess}
 high:=u.LimitBytes-u.LimitBytes/4
 if u.UsedBytes>=high||u.ReservedBytes>=high-u.UsedBytes{return true,nil}
 return s.last.IsZero()||now.Before(s.last)||now.Sub(s.last)>=securityContinuityRecheck,nil
}

type securityCleanupPoll struct{idle int}
func(p *securityCleanupPoll)next(found bool,err error)time.Duration{
 if found||err!=nil{p.idle=0;return securityCleanupActivePoll}
 if p.idle<3{p.idle++}
 if p.idle<3{return securityCleanupActivePoll}
 return securityCleanupIdlePoll
}
