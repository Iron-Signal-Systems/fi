// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build freebsd

package main

import (
	"errors"

	"github.com/Iron-Signal-Systems/fi/go/internal/transportreceiver"
)

type generationRuntimeOptions struct {
	CustodyRoot       string
	Enabled           bool
 RecoveryMaxMembers int
 RecoveryMaxCanonicalBytes uint64
 RecoveryMaxTransferBytes uint64
	MaxCanonicalBytes uint64
	MaxEncodedBytes   uint64
	MaxManifestBytes  uint64
	ReadyRoot         string
	RecordedRoot      string
	VerifiedCacheRoot string
}

func (
	options generationRuntimeOptions,
) validate() error {
	configured :=
		options.CustodyRoot != "" ||
			options.ReadyRoot != "" ||
			options.RecordedRoot != "" ||
			options.VerifiedCacheRoot != "" ||
			options.MaxCanonicalBytes != 0 ||
			options.MaxEncodedBytes != 0 ||
			options.MaxManifestBytes != 0

	if !options.Enabled {
		if configured {
			return errors.New(
				"generation settings require -generation-enable",
			)
		}

		return nil
	}

	if options.CustodyRoot == "" ||
		options.ReadyRoot == "" ||
		options.RecordedRoot == "" ||
		options.MaxCanonicalBytes == 0 ||
		options.MaxEncodedBytes == 0 ||
		options.MaxManifestBytes == 0 {
		return errors.New(
			"-generation-enable requires generation custody/recorded/ready roots and all generation byte limits",
		)
	}

	return nil
}

func (
	options generationRuntimeOptions,
) apply(
	config *transportreceiver.Config,
) {
	if config == nil {
		return
	}

	config.GenerationEnabled =
		options.Enabled
 config.GenerationRecoveryMaxMembers=options.RecoveryMaxMembers
 config.GenerationRecoveryMaxCanonicalBytes=options.RecoveryMaxCanonicalBytes
 config.GenerationRecoveryMaxTransferBytes=options.RecoveryMaxTransferBytes
	config.GenerationCustodyRoot =
		options.CustodyRoot
	config.GenerationReadyRoot =
		options.ReadyRoot
	config.GenerationRecordedRoot =
		options.RecordedRoot
	config.GenerationVerifiedCacheRoot =
		options.VerifiedCacheRoot
	config.GenerationMaxCanonicalBytes =
		options.MaxCanonicalBytes
	config.GenerationMaxEncodedBytes =
		options.MaxEncodedBytes
	config.GenerationMaxManifestBytes =
		options.MaxManifestBytes
}
