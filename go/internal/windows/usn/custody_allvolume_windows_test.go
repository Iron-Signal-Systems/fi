// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usn

import (
	"errors"
	"strings"
	"testing"
)

func TestDedicatedFICustodyRequiresExactlyOnePhysicalVolume(t *testing.T) {
	const h = `\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\`
	const j = `\\?\Volume{11111111-2222-3333-4444-555555555555}\`
	writers := []SourceWriterPath{
		{Name: "capture", Path: `H:\FI\capture`},
		{Name: "spool", Path: `H:\FI\spool`},
		{Name: "stage", Path: `X:\FI\stage`},
		{Name: "state", Path: `H:\FI\state`},
	}
	resolve := func(path string) (string, error) {
		if strings.HasPrefix(path, `H:\`) || strings.HasPrefix(path, `X:\`) {
			return h, nil
		}
		if strings.HasPrefix(path, `J:\`) {
			return j, nil
		}
		return "", errors.New("missing kernel volume identity")
	}
	got, err := resolveDedicatedFICustodyVolume(writers, resolve)
	if err != nil || !strings.EqualFold(got, h) {
		t.Fatalf("mount-path alias resolving to same actual custody volume failed: %q %v", got, err)
	}
	other := append([]SourceWriterPath(nil), writers...)
	other[1].Path = `J:\FI\spool`
	if _, err := resolveDedicatedFICustodyVolume(other, resolve); err == nil {
		t.Fatal("writers on two local NTFS volumes would both be captured by all-volume source plan")
	}
	if _, err := resolveDedicatedFICustodyVolume(writers[:3], resolve); err == nil {
		t.Fatal("missing sender/stage/state isolation preflight was accepted")
	}
	unknown := append([]SourceWriterPath(nil), writers...)
	unknown[3].Path = `Q:\FI\state`
	if _, err := resolveDedicatedFICustodyVolume(unknown, resolve); err == nil {
		t.Fatal("unresolved FI custody writer must block source startup")
	}
	if _, err := resolveDedicatedFICustodyVolume(writers, func(string) (string, error) {
		return "H:", nil
	}); err == nil {
		t.Fatal("drive letter is not a durable physical NTFS identity")
	}
}
