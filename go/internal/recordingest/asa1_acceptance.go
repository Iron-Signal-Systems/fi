//go:build fi_c1_sor_dev && !windows

// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

package recordingest

import(
    "context"
    "crypto/sha256"
    "encoding/json"
    "encoding/hex"
    "errors"
    "fmt"
    "sync"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/jackc/pgx/v5"
)

const asa1AcceptanceProofVersion="fi-asa1-independent-b/1"
type asa1Acceptance struct{
    SQLBatchID int64
    Ready generationrecorder.RollingReadyEntry
    Proof [32]byte
}

// Bind every independent typed commitment, the source-row commitment,
// original manifest/receipt, exact A totals and current trust evidence.
// No SQL payload scan or second cryptographic verification is performed
// here: only the B verifier may supply this in-memory completion.
func asa1AcceptanceFromB(v asa1BVerified)(asa1Acceptance,error){
    var zero asa1Acceptance
    a,e,t:=v.completion,v.completion.SourceEvidence,v.trust
    r:=a.Ready.Receipt
    if err:=r.Validate();err!=nil{return zero,err}
    if a.SQLBatchID<1||a.Ready!=e.Ready||a.Records!=e.Records||a.Bytes!=e.Bytes||
        a.Records<1||a.Bytes<1||uint64(a.Records)!=r.Records||uint64(a.Bytes)!=r.DataBytes||
        t.SourceID!=r.Original.SourceID||t.BatchID!=r.Original.Entry.BatchID||
        t.InventorySHA256!=r.Original.ProofSHA256||t.CheckedAt.IsZero()||e.Commitment==([32]byte{}){
        return zero,errors.New("ASA-1 acceptance: incomplete independent B result")
    }
    for _,d:=range []string{a.Ready.ReceiptSHA256,t.InventorySHA256,t.CertificateSHA256,t.RootSHA256,t.IssuerSHA256,t.CRLSHA256}{
        if _,err:=asa1Digest(d);err!=nil{return zero,err}
    }
    var total int64
    for _,n:=range a.Families{
        if n<0||n>a.Records-total{return zero,errors.New("ASA-1 acceptance: invalid family totals")}
        total+=n
    }
    if total!=a.Records{return zero,errors.New("ASA-1 acceptance: incomplete family totals")}
    components:=[]asa1RawUSNEvidence{e.RawUSN,e.USNMetadata.Headers,e.USNMetadata.Selective,e.USNMetadata.Triggers,
        e.USNAdditional.Exclusions,e.USNAdditional.Scoped,e.USNAdditional.Changes,
        e.Security.Events,e.Security.Scopes,e.Security.Fields,e.Coverage.Coverage,e.Coverage.Policies,e.Coverage.Roots,e.Coverage.Gaps,e.File}
    components=append(components,e.FileChildren[:]...)
    components=append(components,e.Support[:]...)
    for _,p:=range components{
        if p.Rows<0||p.Commitment==([32]byte{}){return zero,errors.New("ASA-1 acceptance: missing typed commitment")}
    }
    // Struct JSON has stable field order and canonical map key order.
    // The versioned digest covers the entire evidence object rather
    // than an incomplete list of selected component hashes.
    raw,err:=json.Marshal(struct{Completion asa1ACompletion;Trust any}{a,t})
    if err!=nil{return zero,err}
    h:=sha256.New()
    asa1HashString(h,"FI-ASA1-INDEPENDENT-B-ACCEPTANCE/1")
    _,_=h.Write(raw)
    out:=asa1Acceptance{SQLBatchID:a.SQLBatchID,Ready:a.Ready}
    copy(out.Proof[:],h.Sum(nil))
    return out,nil
}
func(a asa1Acceptance)args()([]any,error){
    r:=a.Ready.Receipt
    if err:=r.Validate();err!=nil{return nil,err}
    if a.SQLBatchID<1||a.Proof==([32]byte{})||r.Records>1<<63-1||r.DataBytes>1<<63-1||r.Original.Entry.ManifestBytes>1<<63-1{
        return nil,errors.New("ASA-1 acceptance: incomplete marker")
    }
    raw,err:=json.Marshal(r);if err!=nil{return nil,err}
    h:=sha256.Sum256(append(raw,'\n'))
    receipt,err:=asa1Digest(a.Ready.ReceiptSHA256);if err!=nil{return nil,err}
    if fmt.Sprintf("%x",h)!=a.Ready.ReceiptSHA256{return nil,errors.New("ASA-1 acceptance: READY digest mismatch")}
    inventory,err:=asa1Digest(r.Original.ProofSHA256);if err!=nil{return nil,err}
    data,err:=asa1Digest(r.Original.Entry.DataSHA256);if err!=nil{return nil,err}
    manifest,err:=asa1Digest(r.Original.Entry.ManifestSHA256);if err!=nil{return nil,err}
    return []any{a.SQLBatchID,receipt,inventory,int64(r.Records),a.Proof[:],asa1AcceptanceProofVersion,
        r.Original.SourceID,r.Original.Entry.BatchID,int64(r.DataBytes),data,int64(r.Original.Entry.ManifestBytes),manifest},nil
}
const asa1AcceptanceParentPredicate=`
 b.source_batch_id=$1 AND b.recorded_generation_id IS NULL
 AND b.rolling_receipt_sha256=$2 AND b.rolling_inventory_sha256=$3 AND b.record_count=$4
 AND b.rolling_source_id=$7 AND b.batch_id=$8 AND b.data_bytes=$9 AND b.data_sha256=$10
 AND b.manifest_bytes=$11 AND b.manifest_sha256=$12
`
// INSERT only. Existing marker, missing parent or any mismatched field
// is a failure requiring explicit reconciliation, never a retry/upsert.
func insertASA1AcceptanceTx(ctx context.Context,tx pgx.Tx,a asa1Acceptance)error{
    args,err:=a.args();if err!=nil{return err}
    if ctx==nil||tx==nil{return errors.New("ASA-1 acceptance: transaction required")}
    if _,err=tx.Exec(ctx,"SET LOCAL synchronous_commit=on");err!=nil{return err}
    tag,err:=tx.Exec(ctx,`INSERT INTO fi.asa1_batch_acceptance
      (source_batch_id,receipt_sha256,inventory_sha256,records_committed,independent_proof_sha256,proof_version)
      SELECT $1,$2,$3,$4,$5,$6 FROM fi.source_batch b WHERE `+asa1AcceptanceParentPredicate,args...)
    if err!=nil{return err}
    if tag.RowsAffected()!=1{return errors.New("ASA-1 acceptance: original parent mismatch")}
    return nil
}
type asa1AcceptanceReader interface{
    QueryRow(context.Context,string,...any)pgx.Row
}
func readASA1Acceptance(ctx context.Context,q asa1AcceptanceReader,a asa1Acceptance)error{
    args,err:=a.args();if err!=nil{return err}
    var exact bool
    err=q.QueryRow(ctx,`SELECT EXISTS(SELECT 1 FROM fi.source_batch b JOIN fi.asa1_batch_acceptance x USING(source_batch_id)
      WHERE `+asa1AcceptanceParentPredicate+`
      AND x.receipt_sha256=$2 AND x.inventory_sha256=$3 AND x.records_committed=$4
      AND x.independent_proof_sha256=$5 AND x.proof_version=$6)`,args...).Scan(&exact)
    if err!=nil{return err}
    if !exact{return errors.New("ASA-1 acceptance: committed marker differs")}
    return nil
}

// The local dedicated publisher uses its own role/session. B workers
// cannot insert markers. A writer ownership and immutable committed
// rows are required through this short transaction and readback.
func publishASA1Acceptance(ctx context.Context,dsn string,v asa1BVerified)(asa1Acceptance,error){
    var zero asa1Acceptance
    a,err:=asa1AcceptanceFromB(v);if err!=nil{return zero,err}
    owner,_:=ctx.Value(c1ReadyOwnerContextKey{}).(*c1ReadyOwner)
    if owner==nil||owner.session==nil{return zero,errors.New("ASA-1 acceptance: singleton required")}
    owner.mu.Lock()
    err=owner.failed
    if err==nil{err=owner.session.pendingLockHealthy(ctx)}
    owner.mu.Unlock()
    if err!=nil{return zero,err}
    conn,release,err:=leaseC1ControlSQL(ctx,dsn,true);if err!=nil{return zero,err}
    reusable:=false
    defer func(){release(reusable)}()
    tx,err:=conn.BeginTx(ctx,pgx.TxOptions{IsoLevel:pgx.ReadCommitted});if err!=nil{return zero,err}
    defer tx.Rollback(context.Background())
    if err=insertASA1AcceptanceTx(ctx,tx,a);err!=nil{return zero,err}
    if err=tx.Commit(ctx);err!=nil{return zero,fmt.Errorf("ASA-1 acceptance: COMMIT uncertain; retain custody: %w",err)}
    if err=readASA1Acceptance(ctx,conn,a);err!=nil{return zero,err}
    reusable=true
    return a,nil
}

// Coalesced same-source acceptance events. Publication never blocks
// behind A while A is blocked handing off to B. A relay drains the
// bounded distinct-source map when A can receive again. An event racing
// an in-flight send creates another pending event, not a lost wakeup.
type asa1AcceptanceWake struct{
    mu sync.Mutex
    pending map[string]bool
    wake chan struct{}
}
func newASA1AcceptanceWake()*asa1AcceptanceWake{
    return &asa1AcceptanceWake{pending:make(map[string]bool),wake:make(chan struct{},1)}
}
func(w *asa1AcceptanceWake)notify(source string)error{
    if source==""{return errors.New("ASA-1 acceptance: empty notification source")}
    w.mu.Lock()
    if len(w.pending)>=65536&&!w.pending[source]{w.mu.Unlock();return errors.New("ASA-1 acceptance: wake source capacity exhausted")}
    w.pending[source]=true
    w.mu.Unlock()
    select{case w.wake<-struct{}{}:default:}
    return nil
}
func(w *asa1AcceptanceWake)run(ctx context.Context,out chan<- string){
    for{
        if ctx.Err()!=nil{return}
        var source string
        w.mu.Lock()
        for s:=range w.pending{source=s;delete(w.pending,s);break}
        w.mu.Unlock()
        if source==""{
            select{case <-ctx.Done():return;case <-w.wake:continue}
        }
        select{case <-ctx.Done():return;case out<-source:}
    }
}

// Candidate A/B/acceptance pipeline. A parked selective batch resumes
// only after an exact durable marker and post-commit readback. The
// callback is reserved for future retirement; no retirement here.
func runASA1ContinuousAccepted(ctx context.Context,a asa1AConfig,b asa1BConfig,publisherDSN string,q *generationrecorder.RollingReadyQueue,
    activeLimit,parkLimit int,poll time.Duration,onAccepted func(context.Context,asa1Acceptance)error)error{
    if ctx==nil||onAccepted==nil{return errors.New("ASA-1 acceptance: incomplete runtime")}
    if _,err:=c1SoRLocalPublisherConfig(publisherDSN);err!=nil{return err}
    child,cancel:=context.WithCancel(ctx)
    defer cancel()
    wake:=newASA1AcceptanceWake()
    events:=make(chan string)
    done:=make(chan struct{})
    go func(){defer close(done);wake.run(child,events)}()
    err:=runASA1ContinuousAB(child,a,b,q,activeLimit,parkLimit,poll,events,onAccepted,func(c context.Context,v asa1BVerified)error{
        marker,err:=publishASA1Acceptance(c,publisherDSN,v);if err!=nil{return err}
        if err=wake.notify(marker.Ready.Receipt.Original.SourceID);err!=nil{return err}
        return onAccepted(c,marker)
    })
    cancel();<-done
    return err
}

// Durable handoff to the receiver-owned retirement loop. No SoR-side
// mutation of original custody or receiver READY is authorized.
func publishASA1RetirementHandoff(root string,a asa1Acceptance)error{
    return generationrecorder.PublishRollingAcceptance(root,generationrecorder.RollingAcceptanceHandoff{
        Ready:a.Ready,SQLBatchID:a.SQLBatchID,ProofSHA256:hex.EncodeToString(a.Proof[:])})
}
