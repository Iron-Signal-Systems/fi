//go:build fi_c1_sor_dev && !freebsd

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
package recordingest

import "errors"

func c1ReadHostCPUTicks()(c1HostCPUTicks,error){
    return c1HostCPUTicks{},errors.New("FI C1 host CPU measurement requires FreeBSD")
}
