// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// Capacity configuration is independent of the physical volume placement
// contract. Each value is an approved TOTAL for the named producer.
func assignProducerCapacitySetting(p *ficustody.ProducerCapacityPolicies,key,raw string)(bool,error){
	if !strings.HasPrefix(key,"storage.producer."){return false,nil}
	parts:=strings.Split(key,".")
	if len(parts)!=4{return true,errors.New("FI producer capacity key requires one producer and field")}
	var owner *ficustody.ProducerCapacityPolicy
	switch parts[2]{
	case "collector":owner=&p.Collector
	case "governed":owner=&p.Governed
	case "usn":owner=&p.USN
	case "security":owner=&p.Security
	default:return true,fmt.Errorf("unknown FI producer capacity owner %q",parts[2])
	}
	var n uint64
	var err error
	switch parts[3]{
	case "rollover_size","transaction_headroom":
		n,err=parsePositiveUint64(key,raw)
	case "rollover_multiplier":
		n,err=strconv.ParseUint(raw,10,64)
		if err==nil&&(n<3||n>16){err=errors.New("multiplier must be 3 through 16")}
	case "processing_headroom":
		if raw!="0"{n,err=parsePositiveUint64(key,raw)}
	default:return true,fmt.Errorf("unknown FI producer capacity field %q",parts[3])
	}
	if err!=nil{return true,fmt.Errorf("%s: %w",key,err)}
	switch parts[3]{
	case "rollover_size":owner.RolloverBytes=n
	case "rollover_multiplier":owner.WorkingMultiplier=n
	case "transaction_headroom":owner.TransactionHeadroomBytes=n
	case "processing_headroom":owner.ProcessingHeadroomBytes=n
	}
	return true,nil
}

func (b BoundedStorageSettings) IndependentProducerCapacityConfigured()bool{
	return b.ProducerCapacity!=(ficustody.ProducerCapacityPolicies{})
}

// Resolve exact independent allocations from the approved policies and
// an admitted placement. There is no default to shared capacity for a
// partially specified producer contract.
func (b BoundedStorageSettings) ProducerCapacityPlan(p ficustody.BoundedPlacement)([]ficustody.ProducerLaneCapacity,error){
	if !b.IndependentProducerCapacityConfigured(){return nil,errors.New("FI independent producer capacity must be explicitly approved")}
	return ficustody.PlanProducerCapacity(p,b.ProducerCapacity)
}
