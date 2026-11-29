// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package volumecoverage

import (
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/records"
)

func TestExcludeDedicatedCustodyVolumeRetainsOrdinarySourcesAndExplicitGap(t *testing.T) {
	const c = `\\?\Volume{11111111-2222-3333-4444-555555555555}\`
	const g = `\\?\Volume{11111111-2222-3333-4444-666666666666}\`
	const h = `\\?\Volume{11111111-2222-3333-4444-777777777777}\`
	var inventory []DiscoveredVolume
	for i, item := range []struct{ guid, path string }{{c, `C:\`}, {g, `G:\`}, {h, `H:\`}} {
		inventory = append(inventory, DiscoveredVolume{
			Identity: records.VolumeIdentity{MethodVersion: "windows-file-id-info-ntfs/0.1", VolumeGUID: item.guid, VolumeSerial: string(rune('1'+i))},
			NativeVolumeName: item.guid, FileSystem: "NTFS", Local: true,
			MountPaths: []string{item.path},
		})
	}
	plan, err := Build(inventory)
	if err != nil { t.Fatal(err) }
	filtered, err := ExcludeDedicatedCustodyVolume(plan, strings.ToLower(h))
	if err != nil { t.Fatal(err) }
	if len(filtered.Sources) != 2 || len(filtered.Gaps) != 1 {
		t.Fatalf("expected C and G sources plus explicit H custody gap, got sources=%+v gaps=%+v", filtered.Sources, filtered.Gaps)
	}
	for _, source := range filtered.Sources {
		if strings.EqualFold(source.VolumeIdentity.VolumeGUID, h) {
			t.Fatal("dedicated FI writer volume remained in raw USN capture plan")
		}
	}
	if gap := filtered.Gaps[0]; gap.Code != "FIInternalCustodyVolumeExcluded" || !strings.EqualFold(gap.NativeVolumeName, h) || len(gap.MountPaths) != 1 {
		t.Fatalf("FI custody volume excluded without exact visible scope: %+v", gap)
	}
	if len(plan.Sources) != 3 || len(plan.Gaps) != 0 {
		t.Fatal("source plan was mutated instead of independently deriving custody exclusion")
	}
	if _, err := ExcludeDedicatedCustodyVolume(plan, `\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\`); err == nil {
		t.Fatal("undiscovered FI writer volume must stop source startup")
	}
	if _, err := ExcludeDedicatedCustodyVolume(plan, "H:"); err == nil {
		t.Fatal("drive-letter alias may not authorize a physical-volume exclusion")
	}
	one := Plan{Sources: plan.Sources[2:]}
	if _, err := ExcludeDedicatedCustodyVolume(one, h); err == nil {
		t.Fatal("entire source inventory was silently excluded")
	}
}
