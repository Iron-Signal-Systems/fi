// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usn

import (
	"errors"
	"strings"
	"testing"

	"github.com/Iron-Signal-Systems/fi/go/internal/config"
)

func TestVolumeSourceWriterIsolationRejectsSelfCaptureAndAliases(t *testing.T) {
	const captured = "\\\\?\\Volume{11111111-1111-1111-1111-111111111111}"
	const custody = "\\\\?\\Volume{22222222-2222-2222-2222-222222222222}"
	resolve := func(path string) (string, error) {
		switch {
		case strings.HasPrefix(path, "C:\\"):
			return captured, nil
		case strings.HasPrefix(path, "G:\\"):
			return "UNCAPTURED-G", nil
		case strings.HasPrefix(path, "X:\\"):
			return captured, nil // same volume, different drive letter
		case strings.HasPrefix(path, "H:\\"):
			return custody, nil
		default:
			return "", errors.New("unknown mount")
		}
	}
	roots := []string{`C:\FI-Governed-Test`, `G:\FI-Test`}
	safe := []SourceWriterPath{
		{Name: "capture", Path: `H:\FI\capture`},
		{Name: "spool", Path: `H:\FI\spool`},
		{Name: "stage", Path: `H:\FI\stage`},
		{Name: "state", Path: `H:\FI\state`},
	}
	if err := verifyVolumeSourceWriteIsolation(roots, safe, resolve); err != nil {
		t.Fatalf("independent custody unexpectedly rejected: %v", err)
	}
	for _, path := range []string{`C:\ProgramData\FI\usn-capture`, `X:\FI\capture`} {
		writers := append([]SourceWriterPath(nil), safe...)
		writers[0].Path = path
		if err := verifyVolumeSourceWriteIsolation(roots, writers, resolve); err == nil || !strings.Contains(err.Error(), "FEEDBACK BLOCKED") {
			t.Fatalf("self-capture path %q was not rejected: %v", path, err)
		}
	}
	for index := 1; index < len(safe); index++ {
		writers := append([]SourceWriterPath(nil), safe...)
		writers[index].Path = `C:\ProgramData\FI\writer`
		if err := verifyVolumeSourceWriteIsolation(roots, writers, resolve); err == nil {
			t.Fatalf("source-sensitive writer %q may feed captured C: journal", writers[index].Name)
		}
	}
}

func TestVolumeSourceWriterIsolationFailsClosed(t *testing.T) {
	root := []string{`C:\Governed`}
	writer := []SourceWriterPath{{Name:"capture",Path:`H:\Capture`}}
	resolver := func(path string)(string,error) {
		if strings.HasPrefix(path,"C:\\") {return "C-VOL",nil}
		return "",errors.New("volume identity unavailable")
	}
	if err := verifyVolumeSourceWriteIsolation(root,writer,resolver);err==nil {
		t.Fatal("unknown writer identity was accepted")
	}
	if err := verifyVolumeSourceWriteIsolation(root,[]SourceWriterPath{{Name:"capture",Path:"capture"}},resolver);err==nil {
		t.Fatal("relative writer accepted")
	}
	if err := verifyVolumeSourceWriteIsolation(root,writer,nil);err==nil {
		t.Fatal("missing volume resolver accepted")
	}
}

func TestVolumeSourceStorageIsolationRealNTFSDirectory(t *testing.T) {
	dir := t.TempDir()
	if _,err:=sourceStorageVolumeGUID(dir);err!=nil{
		t.Skipf("Windows test directory does not support native NTFS volume GUID: %v",err)
	}
	value:=config.Config{
		GovernedRoots:[]string{dir},
		Collector:config.CollectorSettings{USNMode:"volume-source-v1"},
		Storage:config.StorageSettings{
			USNCaptureDir:dir,
			SpoolDir:dir,
			StageDir:dir,
			StateDir:dir,
		},
	}
	err:=VerifyVolumeSourceStorageIsolation(value)
	if err==nil{
		t.Fatalf("real same-volume source writer not blocked: %v",err)
	}
}

func TestSenderWriterIsolationUsesVerifiedBootstrapGUIDs(t *testing.T) {
    const captured = `\\?\Volume{11111111-1111-1111-1111-111111111111}\`
    const safe = `\\?\Volume{22222222-2222-2222-2222-222222222222}\`
    resolver:=func(path string)(string,error){
        if strings.HasPrefix(path,`H:\`) {return safe,nil}
        if strings.HasPrefix(path,`C:\`) || strings.HasPrefix(path,`X:\`) {return captured,nil}
        return "",errors.New("unrecognized writer volume")
    }
    writers:=[]SourceWriterPath{
        {Name:"capture",Path:`H:\FI\usn-capture`},
        {Name:"spool",Path:`H:\FI\spool`},
        {Name:"stage",Path:`H:\FI\stage`},
        {Name:"state",Path:`H:\FI\state`},
    }
    if err:=verifySourceWritersAgainstCapturedGUIDs([]string{captured},writers,resolver);err!=nil{
        t.Fatalf("safe sender writer topology rejected: %v",err)
    }
    for _,p:=range []string{`C:\ProgramData\FI\spool`,`X:\alias\spool`} {
        variant:=append([]SourceWriterPath(nil),writers...)
        variant[1].Path=p
        if err:=verifySourceWritersAgainstCapturedGUIDs([]string{captured},variant,resolver);err==nil{
            t.Fatalf("sender override on original captured NTFS source %q accepted",p)
        }
    }
    if err:=verifySourceWritersAgainstCapturedGUIDs(nil,writers,resolver);err==nil{
        t.Fatal("sender accepted missing original source-volume witness")
    }
    if err:=verifySourceWritersAgainstCapturedGUIDs([]string{captured,captured},writers,resolver);err==nil{
        t.Fatal("sender accepted duplicate bootstrap identities")
    }
}

func TestFirstReleaseStorageGateRejectsUnrecognizedSourceMode(t *testing.T) {
    for _,mode:=range []string{"volume-source-v2","volume-source-v3","unreviewed"}{
        value:=config.Config{Collector:config.CollectorSettings{USNMode:mode}}
        if err:=VerifyVolumeSourceStorageIsolation(value);err==nil{
            t.Fatalf("unknown internal source mode %q bypassed FI custody gate",mode)
        }
    }
}
