// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/Iron-Signal-Systems/fi/go/internal/transportsender"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/certstore"
)

// runIndependentSenderLane is the independent queue worker. Its caller must
// prove native per-lane custody/ACL and exclusive sender process ownership
// before invoking it. Do not route the legacy shared-spool runtime here.
// A producer may continue publishing while this lane seals or retries.
func runIndependentSenderLane(ctx context.Context, cfg senderConfig) error {
	if ctx == nil || cfg.SourceID == "" || cfg.SpoolDir == "" || cfg.StageDir == "" ||
		cfg.GenerationInterval <= 0 || cfg.GenerationMaxEncodedBytes == 0 ||
		cfg.GenerationTransferTimeout <= 0 || cfg.RetryBackoff <= 0 ||
		cfg.BatchSigningCertificateSHA256 == "" || cfg.ManifestPath != "" {
		return errors.New("FI independent sender lane requires exact admitted generation configuration")
	}
	for ctx.Err() == nil {
		completed, err := transportsender.ResumeAcknowledgedIndependentClaim(ctx, cfg.SpoolDir, cfg.StageDir, cfg.SourceID)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return nil
			}
			return fmt.Errorf("FI independent acknowledged recovery: %w", err)
		}
		if completed {
			continue
		}
		claim, found, err := transportsender.NextIndependentClaim(ctx, cfg.SpoolDir, cfg.StageDir, cfg.SourceID, cfg.GenerationMaxEncodedBytes)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return nil
			}
			return fmt.Errorf("FI independent claim selection: %w", err)
		}
		if !found {
			if !waitGenerationWorker(ctx, cfg.GenerationInterval) {
				return nil
			}
			continue
		}
		identity, err := certstore.LoadLocalMachineSigningIdentity(cfg.BatchSigningCertificateSHA256)
		if err != nil {
			return fmt.Errorf("FI independent batch signing identity: %w", err)
		}
		generation, sealErr := transportsender.SealIndependentClaim(ctx, cfg.SpoolDir, cfg.StageDir,
			transportsender.GenerationSealConfig{
				SourceID: cfg.SourceID,
				BatchSigner: identity.Signer,
				BatchSigningCertificate: identity.Certificate,
				MaxCanonicalBytes: cfg.GenerationMaxEncodedBytes,
				MaxEncodedBytes: cfg.GenerationMaxEncodedBytes,
			})
		closeErr := identity.Close()
		if sealErr != nil || closeErr != nil {
			if ctx.Err() != nil && errors.Is(sealErr, ctx.Err()) && closeErr == nil {
				return nil
			}
			return fmt.Errorf("FI independent seal: %w", errors.Join(sealErr, closeErr))
		}
		if generation.GenerationID != claim.GenerationID {
			return errors.New("FI independent sealed identity differs from active claim")
		}

		// Retry the exact signed generation, not the snapshot/build phase.
		// A transfer deadline never includes local hashing or compression.
		for ctx.Err() == nil {
			attempt, cancel := context.WithTimeout(ctx, cfg.GenerationTransferTimeout)
			err := deliverIndependentLaneGeneration(attempt, cfg, generation)
			cancel()
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return nil
			}
			if !retryableSenderTransportState(err) {
				return fmt.Errorf("FI independent delivery fail-stopped: %w", err)
			}
			fmt.Fprintf(os.Stderr, "FI independent generation %s retry: %v\n", generation.GenerationID, err)
			if !waitGenerationWorker(ctx, cfg.RetryBackoff) {
				return nil
			}
		}
		if ctx.Err() != nil {
			// The next start will finish a durable ACK, if one was written.
			return nil
		}
		completed, err = transportsender.ResumeAcknowledgedIndependentClaim(ctx, cfg.SpoolDir, cfg.StageDir, cfg.SourceID)
		if err != nil {
			if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return nil
			}
			return fmt.Errorf("FI independent retirement fail-stopped: %w", err)
		}
		if !completed {
			return errors.New("FI independent delivery succeeded without recoverable acknowledged retirement")
		}
		fmt.Printf("IndependentGenerationCompleted:%s\n", generation.GenerationID)
	}
	return nil
}

func deliverIndependentLaneGeneration(ctx context.Context, cfg senderConfig, generation transportsender.TransportGeneration) error {
	conn, closeTransport, err := dialAuthenticatedSenderTransport(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeTransport()
	_, err = transportsender.DeliverIndependentClaim(ctx, cfg.StageDir, generation, conn)
	return err
}
