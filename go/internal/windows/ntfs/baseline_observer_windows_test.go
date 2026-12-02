// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
//
//go:build windows

package ntfs

import(
    "context"
    "crypto/sha256"
    "encoding/binary"
    "encoding/hex"
    "fmt"
    "os"
    "path/filepath"
    "testing"

    "github.com/Iron-Signal-Systems/fi/go/internal/records"
)

// This exercises the real Windows handle collector, not a mocked result.
// A worker holds one verified root context while completing two independent
// file observations and their integrated content hashes.
func TestBaselineObserverRetainsRootAndVerifiesEveryFile(t *testing.T){
    root:=t.TempDir()
    content1:=[]byte("FI baseline worker full-file test one")
    content2:=[]byte("FI baseline worker full-file test two")
    first:=filepath.Join(root,"first.txt")
    second:=filepath.Join(root,"second.txt")
    if err:=os.WriteFile(first,content1,0600);err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(second,content2,0600);err!=nil{t.Fatal(err)}
    sacl:=make([]byte,20)
    sacl[0]=1
    binary.LittleEndian.PutUint16(sacl[2:4],0x8000)
    saclCalls:=0
    reader:=func(ctx context.Context,governedRoot string,_ uint64,_ uint16)([]byte,error){
        if ctx==nil||governedRoot!=root{
            t.Fatalf("wrong baseline SACL scope: root=%q",governedRoot)
        }
        saclCalls++
        return append([]byte(nil),sacl...),nil
    }
    worker,err:=OpenBaselineObserver(context.Background(),"scope-retained-root",root,reader)
    if err!=nil{t.Fatal(err)}
    defer worker.Close()
    for _,sample:=range []struct{path string;bytes []byte}{
        {first,content1},{second,content2},
    }{
        observation,err:=worker.Observe(context.Background(),sample.path)
        if err!=nil{t.Fatalf("observe %s: %v",sample.path,err)}
        if observation.ContentHashes==nil||
            observation.ContentHashes.State!=records.ContentHashPresent{
            t.Fatalf("worker failed integrated content collection: %+v",observation.ContentHashes)
        }
        digest:=sha256.Sum256(sample.bytes)
        if observation.ContentHashes.SHA256!=hex.EncodeToString(digest[:]){
            t.Fatalf("worker returned wrong SHA256 for %s",sample.path)
        }
        if err:=ValidateObservation(observation);err!=nil{
            t.Fatalf("unverified worker result %s: %v",sample.path,err)
        }
    }
    if saclCalls!=2{t.Fatalf("SACL authority was skipped: calls=%d",saclCalls)}
    if err:=worker.Close();err!=nil{t.Fatal(err)}
    if _,err:=worker.Observe(context.Background(),first);err==nil{
        t.Fatal("closed worker accepted unverified file")
    }
}

func TestBaselineObserverRejectsOutOfRootTask(t *testing.T){
    root:=t.TempDir()
    elsewhere:=t.TempDir()
    outside:=filepath.Join(elsewhere,"outside.txt")
    if err:=os.WriteFile(outside,[]byte("not in source"),0600);err!=nil{t.Fatal(err)}
    reader:=func(context.Context,string,uint64,uint16)([]byte,error){
        t.Fatal("SACL broker should not read an outside-volume object")
        return nil,nil
    }
    worker,err:=OpenBaselineObserver(context.Background(),"scope-containment",root,reader)
    if err!=nil{t.Fatal(err)}
    defer worker.Close()
    if _,err:=worker.Observe(context.Background(),outside);err==nil{
        t.Fatal("worker bypassed governed-root containment")
    }
}


// Compare equivalent native NTFS work with the original retained-root walker
// and the per-object root-reopen regression. This is a bounded synthetic
// microbenchmark, not the complete durable queue/spool or physical 22B rate.
// The same injected SACL descriptor isolates collector overhead from IPC.
func BenchmarkGovernedBaselineNativeTraversal(b *testing.B) {
    ctx := context.Background()
    root := b.TempDir()
    const files = 64
    paths := []string{root}
    for i := 0; i < files; i++ {
        path := filepath.Join(root, fmt.Sprintf("file-%03d.txt", i))
        if err := os.WriteFile(path, []byte("FI native traversal fixture"), 0600); err != nil { b.Fatal(err) }
        paths = append(paths, path)
    }
    sacl := make([]byte, 20)
    sacl[0] = 1
    binary.LittleEndian.PutUint16(sacl[2:4], 0x8000)
    reader := func(_ context.Context, boundRoot string, _ uint64, _ uint16) ([]byte, error) {
        if boundRoot != root { return nil, fmt.Errorf("unexpected SACL root %q", boundRoot) }
        return append([]byte(nil), sacl...), nil
    }
    const scope = "benchmark-native-governed"
    validate := func(t *testing.B, o Observation, err error) {
        t.Helper()
        if err != nil { t.Fatal(err) }
        if o.ContentHashes == nil { t.Fatal("missing integrated content result") }
        if err := ValidateObservation(o); err != nil { t.Fatal(err) }
    }
    b.Run("RootReopenedForEveryObject", func(b *testing.B) {
        b.ReportAllocs()
        b.ResetTimer()
        for i := 0; i < b.N; i++ {
            for _, path := range paths {
                o, err := CollectPathWithSACLReader(ctx, scope, root, path, reader)
                validate(b, o, err)
            }
        }
        b.ReportMetric(float64(b.N*len(paths))/b.Elapsed().Seconds(), "observations/s")
    })
    b.Run("PersistentRootObserver", func(b *testing.B) {
        b.ReportAllocs()
        b.ResetTimer()
        for i := 0; i < b.N; i++ {
            observer, err := OpenBaselineObserver(ctx, scope, root, reader)
            if err != nil { b.Fatal(err) }
            for _, path := range paths {
                o, err := observer.Observe(ctx, path)
                if err != nil { _ = observer.Close(); b.Fatal(err) }
                validate(b, o, nil)
            }
            if err := observer.Close(); err != nil { b.Fatal(err) }
        }
        b.ReportMetric(float64(b.N*len(paths))/b.Elapsed().Seconds(), "observations/s")
    })
    b.Run("OriginalWalkerIncludingEnumeration", func(b *testing.B) {
        b.ReportAllocs()
        b.ResetTimer()
        for i := 0; i < b.N; i++ {
            seen := make(map[string]bool, len(paths))
            err := walkGovernedRootWithSACLReader(ctx, scope, root, reader, func(path string, o Observation, err error) error {
                if err != nil { return err }
                if seen[path] { return fmt.Errorf("duplicate traversal path %q", path) }
                seen[path] = true
                validate(b, o, nil)
                return nil
            })
            if err != nil { b.Fatal(err) }
            for _, path := range paths {
                if !seen[path] { b.Fatalf("walker omitted %q", path) }
            }
            if len(seen) != len(paths) { b.Fatal("walker count mismatch") }
        }
        b.ReportMetric(float64(b.N*len(paths))/b.Elapsed().Seconds(), "observations/s")
    })
}
