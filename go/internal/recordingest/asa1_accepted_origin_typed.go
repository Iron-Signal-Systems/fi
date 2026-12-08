//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recordingest

import ("errors";"sort")

// Consume the already validated typed payload from P5. No raw JSON
// re-decode, no source scan, no guessed interval or inferred trigger.
func asa1SelectiveDemand(record rollingPreparedRecord)(c1V1Demand,error){
    if record.source.Record.RecordKind!="USNSelectiveObservation"||record.source.privateC1ValidatedUSNSelective==nil{
        return c1V1Demand{},errors.New("ASA-1 USN: exact typed selective preparation required")
    }
    v:=record.source.privateC1ValidatedUSNSelective.value
    if v.GovernedScopeID!=record.source.Record.ScopeID||len(v.TriggerUSNs)==0||len(v.TriggerUSNs)>65536{
        return c1V1Demand{},errors.New("ASA-1 USN: invalid prepared selective identity or trigger count")
    }
    d:=c1V1Demand{interval:c1V1SelectiveInterval(v),volume:v.VolumeIdentity,identity:v.FileIdentity,counts:make(map[string]int64)}
    for _,u:=range v.TriggerUSNs{d.counts[u]++}
    for u:=range d.counts{d.triggers=append(d.triggers,u)}
    sort.Strings(d.triggers)
    return d,nil
}

