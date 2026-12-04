// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package install

import(
 "errors"
 "fmt"
 "slices"
 "sort"
 "strings"

 "github.com/Iron-Signal-Systems/fi/go/internal/config"
 "github.com/Iron-Signal-Systems/fi/go/internal/ficustody"
)

// Never alias the operator's volume slice across approval or normalize
// the caller's memory. The configuration parser remains the validator.
func cloneApprovedBoundedStorage(b config.BoundedStorageSettings)config.BoundedStorageSettings{
 b.Volumes=append([]config.WorkingVolumeSettings(nil),b.Volumes...)
 sort.Slice(b.Volumes,func(i,j int)bool{return b.Volumes[i].Drive<b.Volumes[j].Drive})
 return b
}
func sameApprovedBoundedStorage(a,b config.BoundedStorageSettings)bool{
 return a.ProducerCapacity==b.ProducerCapacity&&a.WorkingMultiplier==b.WorkingMultiplier&&a.PoolPath==b.PoolPath&&a.PoolMode==b.PoolMode&&
  a.PoolMaxSize==b.PoolMaxSize&&a.PoolOutageWindow==b.PoolOutageWindow&&a.DeliveryWorkers==b.DeliveryWorkers&&
  slices.Equal(a.Volumes,b.Volumes)
}
func renderApprovedBoundedStorage(w *strings.Builder,b config.BoundedStorageSettings)error{
 if w==nil||strings.ContainsAny(b.PoolPath+b.PoolMode,"\r\n"){return errors.New("FI bounded storage contains invalid line break")}
 fmt.Fprintf(w,"\nstorage.working.rollover_multiplier = %d\n",b.WorkingMultiplier)
 if b.IndependentProducerCapacityConfigured(){
  if err:=b.ProducerCapacity.Validate();err!=nil{return err}
  for _,v:=range []struct{name string;p ficustody.ProducerCapacityPolicy}{
   {"collector",b.ProducerCapacity.Collector},{"governed",b.ProducerCapacity.Governed},{"usn",b.ProducerCapacity.USN},{"security",b.ProducerCapacity.Security},
  }{
   fmt.Fprintf(w,"storage.producer.%s.rollover_size = %d\nstorage.producer.%s.rollover_multiplier = %d\nstorage.producer.%s.transaction_headroom = %d\nstorage.producer.%s.processing_headroom = %d\n",v.name,v.p.RolloverBytes,v.name,v.p.WorkingMultiplier,v.name,v.p.TransactionHeadroomBytes,v.name,v.p.ProcessingHeadroomBytes)
  }
 }
 for _,v:=range b.Volumes{
  if len(v.Drive)!=1||v.Drive[0]<'A'||v.Drive[0]>'Z'||strings.ContainsAny(v.Root,"\r\n"){return errors.New("FI bounded volume contains invalid key or path")}
  fmt.Fprintf(w,"storage.volume.%s.root = %s\nstorage.volume.%s.rollover_size = %d\nstorage.volume.%s.min_free = %d\n",v.Drive,v.Root,v.Drive,v.RolloverSize,v.Drive,v.MinFree)
 }
 fmt.Fprintf(w,"sender.pool.path = %s\nsender.pool.mode = %s\nsender.pool.max_size = %d\nsender.delivery_workers = %d\n",b.PoolPath,b.PoolMode,b.PoolMaxSize,b.DeliveryWorkers)
 if b.PoolOutageWindow!=0{fmt.Fprintf(w,"sender.pool.outage_window = %s\n",b.PoolOutageWindow)}
 return nil
}
