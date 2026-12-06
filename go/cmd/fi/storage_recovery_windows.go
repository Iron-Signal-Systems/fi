// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//go:build windows

package main

import (
	"context"
	"fmt"
	"time"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/storagebroker"
)

func runInstalledStorageRecovery() error {
	c, _, err := config.LoadDefault()
	if err != nil { return err }
	if c.Storage.Layout != config.IndependentStorageLayout {
		return fmt.Errorf("storage recovery requires installed independent custody")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	return storagebroker.RecoverInstalledStorage(ctx, func(stage, name string) {
		fmt.Printf("FI storage recovery: %s %s\n", stage, name)
	})
}
