// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package usnbroker

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Bind once, before listener admission. Keys are exact frozen native sources.
// Never accept a missing, relative, duplicate or foreign route; never search
// other roots if a run marker is absent. Legacy single-root callers remain
// separate from bounded installed callers.
func (a *authoritySnapshot) bindServerStateRoots(roots map[string]string) error {
	if a == nil || a.serverStateRoots != nil || len(roots) == 0 || len(roots) != len(a.serverSources) {
		return errors.New("FI bounded broker state route inventory mismatch")
	}
	bound := make(map[string]string, len(roots))
	seen := make(map[string]bool, len(roots))
	for drive := range a.serverSources {
		path := roots[drive]
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.EqualFold(filepath.VolumeName(path), drive+":") {
			return fmt.Errorf("FI bounded broker missing or invalid state route for %s", drive)
		}
		key := strings.ToLower(path)
		if seen[key] {
			return errors.New("FI bounded broker duplicate state root")
		}
		seen[key] = true
		bound[drive] = path
	}
	a.serverStateRoots = bound
	return nil
}
