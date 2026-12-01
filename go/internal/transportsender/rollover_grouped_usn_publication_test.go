// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package transportsender

import (
    "errors"
    "fmt"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
)

// Execute the REAL FI sender rollover against an independently verified group.
// An ordinary source group may consist of several small USN capture intervals;
// generation rollover must never move an unverified prefix or split a completed
// group across a frozen and active spool generation.
func TestRealSenderRolloverDoesNotStealOrSplitGroupedUSNPublication(t *testing.T) {
    spoolDir := filepath.Join(t.TempDir(), "custody", "spool")
    writer, err := spool.NewDeferredWriter(spoolDir, spool.DefaultBatchSize,
        spool.CollectorIdentity{
            ExecutablePath: "FICollector-test",
            ExecutableSHA256: strings.Repeat("a", 64),
        })
    if err != nil { t.Fatal(err) }
    for i := 0; i < 2; i++ {
        if err := writer.Append("USNVolumeHeader", "volume-1",
            map[string]int{"source_interval":i}); err != nil { t.Fatal(err) }
    }
    if err := writer.Close(); err != nil { t.Fatal(err) }

    // Sender may run its normal rollover periodically even while the
    // collector holds privately prepared source evidence. Nothing may be
    // frozen, published, retired or silently recovered from that private work.
    if raw, found, err := RolloverPublishedSpool(spoolDir); err != nil || found {
        t.Fatalf("rollover froze unverified FI source group: found=%t raw=%+v err=%v",found,raw,err)
    }

    receiptEntered := make(chan struct{})
    permitReceipt := make(chan struct{})
    publishDone := make(chan error,1)
    go func() {
        _, err := writer.PublishDeferredVerified(
            func(private []spool.FinalizedBatch) error {
                if len(private)!=1 || private[0].Manifest.RecordCount!=2 {
                    return fmt.Errorf("expected one 2-interval transport batch")
                }
                v,err:=spool.VerifyManifest(private[0].ManifestPath)
                if err!=nil || !v.Verified {return fmt.Errorf("private original group: %v",err)}
                return nil
            },
            func(batches []spool.FinalizedBatch, proof spool.PublishedGroupProof) error {
                if proof.Digest()!=spool.ManifestRosterDigest(batches) {
                    return errors.New("group manifest publication receipt changed")
                }
                close(receiptEntered)
                <-permitReceipt
                return nil
            },
        )
        publishDone<-err
    }()
    select {
    case <-receiptEntered:
    case <-time.After(12*time.Second):
        close(permitReceipt)
        t.Fatal("grouped original source did not reach durable receipt")
    }
    rolloverAttempted := make(chan struct{})
    rolloverDone := make(chan struct{
        raw RawGeneration
        found bool
        err error
    },1)
    go func() {
        close(rolloverAttempted)
        raw,found,err:=RolloverPublishedSpool(spoolDir)
        rolloverDone<-struct{
            raw RawGeneration
            found bool
            err error
        }{raw,found,err}
    }()
    <-rolloverAttempted
    select {
    case got:=<-rolloverDone:
        close(permitReceipt)
        t.Fatalf("rollover crossed grouped completion lock: %+v",got)
    case <-time.After(150*time.Millisecond):
    }
    close(permitReceipt)
    select {
    case err:=<-publishDone:
        if err!=nil {t.Fatalf("grouped sender handoff failed: %v",err)}
    case <-time.After(12*time.Second):
        t.Fatal("grouped sender handoff failed to finish")
    }
    var rolled struct{
        raw RawGeneration
        found bool
        err error
    }
    select {
    case rolled=<-rolloverDone:
    case <-time.After(12*time.Second):
        t.Fatal("sender rollover never completed after grouped source receipt")
    }
    if rolled.err!=nil || !rolled.found {
        t.Fatalf("completed USN transport batch was not frozen: %+v",rolled)
    }
    entries,err:=os.ReadDir(rolled.raw.GenerationDir)
    if err!=nil {t.Fatal(err)}
    manifests:=0
    for _,e:=range entries{
        if !strings.HasSuffix(e.Name(),".manifest.json"){continue}
        manifests++
        check,err:=spool.VerifyManifest(filepath.Join(rolled.raw.GenerationDir,e.Name()))
        if err!=nil || !check.Verified || check.Manifest.RecordCount!=2{
            t.Fatalf("frozen grouped original USN manifest altered: %+v %v",check,err)
        }
    }
    if manifests!=1{
        t.Fatalf("rollover split one verified grouped USN batch into %d manifests",manifests)
    }
    active,err:=os.ReadDir(spoolDir)
    if err!=nil || len(active)!=0 {
        t.Fatalf("verified group left half-published active source: %d %v",len(active),err)
    }
}
