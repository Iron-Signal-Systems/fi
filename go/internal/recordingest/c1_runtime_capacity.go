//go:build fi_c1_sor_dev

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import (
    "fmt"
    "strconv"
)

func c1RuntimeCapacity(raw,name string,defaultValue,min,max int)(int,error){
    if raw==""{return defaultValue,nil}
    n,err:=strconv.Atoi(raw)
    if err!=nil||n<min||n>max{return 0,fmt.Errorf("FI C1: %s must be %d..%d, got %q",name,min,max,raw)}
    return n,nil
}
func c1RuntimeP5WorkerMax(raw string)(int,error){
    return c1RuntimeCapacity(raw,"FI_C1_P5_WORKERS_MAX",privateP5MaxWorkers,privateDynamicMinWorkers,privateP5MaxWorkers)
}
func c1RuntimeSQLQueueMax(raw string)(int,error){
    return c1RuntimeCapacity(raw,"FI_C1_SQL_QUEUE_MAX",64,1,1024)
}
