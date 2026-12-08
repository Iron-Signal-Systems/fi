// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build freebsd

package transportreceiver

import(
    "bytes"
    "context"
    "crypto/sha256"
    "crypto/tls"
    "crypto/x509"
    "crypto/x509/pkix"
    "encoding/asn1"
    "encoding/hex"
    "encoding/json"
    "fmt"
    "io"
    "math/big"
    "net"
    "os"
    "path/filepath"
    "strconv"
    "strings"
    "sync"
    "testing"
    "time"

    "github.com/Iron-Signal-Systems/fi/go/internal/spool"
    "github.com/Iron-Signal-Systems/fi/go/internal/generationrecorder"
    "github.com/Iron-Signal-Systems/fi/go/internal/transportgeneration"
    "github.com/Iron-Signal-Systems/fi/go/internal/transporttrust"
)
func rollingTestCount(t *testing.T,name string,def,max int)int{
    t.Helper()
    if raw:=os.Getenv(name);raw!=""{
        n,err:=strconv.Atoi(raw)
        if err!=nil||n<1||n>max{t.Fatalf("%s outside 1..%d",name,max)}
        return n
    }
    return def
}

// Physical native test only: generated certificates, loopback socket,
// temporary roots and no real sender retirement or database access.
func TestRollingC220Loopback(t *testing.T){
    const sourceID="iss-rolling-test.invalid"
    const serverName="fi-rolling-receiver.test.invalid"
    batches:=rollingTestCount(t,"FI_ROLLING_TEST_BATCHES",4,32)
    records:=rollingTestCount(t,"FI_ROLLING_TEST_RECORDS_PER_BATCH",25000,250000)
    workers:=rollingTestCount(t,"FI_ROLLING_TEST_SESSIONS",1,4)
    corpus:=os.Getenv("FI_ROLLING_TEST_CORPUS_ROOT")
    now:=time.Now().UTC().Truncate(time.Second)
    rootKey:=newIntakeTestRSAKey(t)
    rt:=&x509.Certificate{SerialNumber:big.NewInt(8000),Subject:pkix.Name{CommonName:"Rolling Test Root"},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour*24),KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageCRLSign,BasicConstraintsValid:true,IsCA:true,SubjectKeyId:[]byte{80,1,2,3}}
    root:=createIntakeTestCertificate(t,rt,rt,&rootKey.PublicKey,rootKey)
    issuerKey:=newIntakeTestRSAKey(t)
    it:=&x509.Certificate{SerialNumber:big.NewInt(8001),Subject:pkix.Name{CommonName:"Rolling Test Issuer"},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour*24),KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageCRLSign,BasicConstraintsValid:true,IsCA:true,SubjectKeyId:[]byte{81,1,2,3}}
    issuer:=createIntakeTestCertificate(t,it,root,&issuerKey.PublicKey,rootKey)
    crl:=createIntakeTestCRL(t,issuer,issuerKey,now,nil)
    serverKey:=newIntakeTestRSAKey(t)
    st:=&x509.Certificate{SerialNumber:big.NewInt(8002),Subject:pkix.Name{CommonName:serverName},DNSNames:[]string{serverName},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour*24),KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
    serverLeaf:=createIntakeTestCertificate(t,st,root,&serverKey.PublicKey,rootKey)
    clientKey:=newIntakeTestRSAKey(t)
    transportOID:=asn1.ObjectIdentifier{1,3,6,1,4,1,311,21,8,100,3}
    ct:=&x509.Certificate{SerialNumber:big.NewInt(8003),Subject:pkix.Name{CommonName:sourceID},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour*24),KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},ExtraExtensions:[]pkix.Extension{receiverTestCertificateTemplateExtension(t,transportOID)}}
    clientLeaf:=createIntakeTestCertificate(t,ct,issuer,&clientKey.PublicKey,issuerKey)
    batchKey:=newIntakeTestRSAKey(t)
    bt:=&x509.Certificate{SerialNumber:big.NewInt(8004),Subject:pkix.Name{CommonName:sourceID},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour*24),KeyUsage:x509.KeyUsageDigitalSignature,BasicConstraintsValid:true,ExtraExtensions:[]pkix.Extension{receiverTestCertificateTemplateExtension(t,receiverTestBatchSigningTemplateOID)}}
    batchLeaf:=createIntakeTestCertificate(t,bt,issuer,&batchKey.PublicKey,issuerKey)
    transportIdentity,err:=transporttrust.IdentityFromCertificate(clientLeaf,issuer)
    if err!=nil{t.Fatal(err)}
    batchIdentity,err:=transporttrust.IdentityFromCertificate(batchLeaf,issuer)
    if err!=nil{t.Fatal(err)}
    source:=transporttrust.SourceAuthorization{Enabled:true,SourceID:sourceID,Transport:transportIdentity,BatchSigning:batchIdentity}
    config:=validTestConfig(t)
    config.Root=root
    config.BatchIssuer=issuer
    config.BatchCRL=crl
    config.TransportIssuer=issuer
    config.TransportCRL=crl
    config.Source=source
    config.ServerCertificate=tls.Certificate{Certificate:[][]byte{serverLeaf.Raw},PrivateKey:serverKey,Leaf:serverLeaf}
    custody,recorded,frozen:=t.TempDir(),t.TempDir(),t.TempDir()
    for _,p:=range []string{custody,recorded,frozen}{if err=os.Chmod(p,0700);err!=nil{t.Fatal(err)}}
    config.Rolling=&RollingListenerConfig{CustodyRoot:custody,RecordedRoot:recorded,MaxEnvelopeBytes:75<<30,MaxWireBytes:1<<30,MaxBatchDataBytes:512<<20,MaxManifestBytes:1<<20,DecoderConcurrency:4,CPUTargetPercent:85,MinFreeBytes:64<<20,SessionTimeout:10*time.Minute,Intake:generationrecorder.DefaultRollingIntakeLimits()}
    if err=validateConfig(config);err!=nil{t.Fatal(err)}
    if err=prepareRollingListener(&config);err!=nil{t.Fatal(err)}
    entries:=make([]transportgeneration.BatchInventoryEntry,0,batches)
    paths:=make(map[string][2]string)
    counts:=make(map[string]uint64)
    if corpus!=""{
        entries,paths,counts=rollingNativeRealCorpus(t,corpus,batches)
        batches=len(entries)
    }else{for i:=0;i<batches;i++{
        id:=fmt.Sprintf("20261208T120000.%09dZ-%016x",i,i+1)
        var data bytes.Buffer
        for j:=0;j<records;j++{
            // Representative framing only, not a production typed USN corpus.
            fmt.Fprintf(&data,"{\"record\":%d,\"batch\":%d,\"path\":\"G:\\\\FI-Test\\\\file-%012d.dat\"}\n",j,i,j)
        }
        writeGenerationTransactionBatch(t,frozen,id,data.Bytes(),"")
        manifest,err:=os.ReadFile(filepath.Join(frozen,"batch-"+id+".manifest.json"))
        if err!=nil{t.Fatal(err)}
        dh,mh:=sha256.Sum256(data.Bytes()),sha256.Sum256(manifest)
        entries=append(entries,transportgeneration.BatchInventoryEntry{BatchID:id,DataBytes:uint64(data.Len()),DataSHA256:hex.EncodeToString(dh[:]),ManifestBytes:uint64(len(manifest)),ManifestSHA256:hex.EncodeToString(mh[:])})
        paths[id]=[2]string{filepath.Join(frozen,"batch-"+id+".manifest.json"),filepath.Join(frozen,"batch-"+id+".jsonl")}
        counts[id]=uint64(records)
    }}
    var totalRecords,totalBytes uint64
    for _,entry:=range entries{totalRecords+=counts[entry.BatchID];totalBytes+=entry.DataBytes}
    if workers>batches{workers=batches}
    t.Logf("ROLLING_NATIVE_CORPUS real=%t batches=%d records=%d bytes=%d sessions=%d",corpus!="",batches,totalRecords,totalBytes,workers)
    listener,err:=net.Listen("tcp","127.0.0.1:0")
    if err!=nil{t.Fatal(err)}
    defer listener.Close()
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    roots:=x509.NewCertPool();roots.AddCert(root)
    // Accept exactly one independently authenticated connection per shard,
    // using the same process-wide coordinator. No claims about pipelining
    // within a single TCP connection.
    send:=func(envelope string,retry bool){
        t.Helper()
        done:=make(chan error,workers)
        var acceptedMu sync.Mutex
        var acceptedRecords,acceptedBatches,acceptedRetries uint64
        for i:=0;i<workers;i++{go func(){
            conn,e:=listener.Accept()
            if e!=nil{done<-e;return}
            result,e:=receiveConnection(ctx,config,newServerTLSConfig(config),conn)
            acceptedMu.Lock()
            acceptedRecords+=result.RollingNewRecords
            acceptedBatches+=result.RollingNewBatches
            acceptedRetries+=result.RollingRetryBatches
            acceptedMu.Unlock()
            done<-e
        }()}
        type outcome struct{acked,opened int;err error}
        sent:=make(chan outcome,workers)
        start:=time.Now()
        for i:=0;i<workers;i++{
            shard:=append([]transportgeneration.BatchInventoryEntry(nil),entries[i*batches/workers:(i+1)*batches/workers]...)
            sessionID:=fmt.Sprintf("%s-%d",envelope,i)
            go func(){
                var result outcome
                defer func(){sent<-result}()
                dialer:=&net.Dialer{Timeout:10*time.Second}
                conn,e:=tls.DialWithDialer(dialer,"tcp",listener.Addr().String(),&tls.Config{RootCAs:roots,ServerName:serverName,Certificates:[]tls.Certificate{{Certificate:[][]byte{clientLeaf.Raw},PrivateKey:clientKey,Leaf:clientLeaf}},MinVersion:tls.VersionTLS12})
                if e!=nil{result.err=e;return}
                defer conn.Close()
                if e=conn.SetDeadline(time.Now().Add(10*time.Minute));e!=nil{result.err=e;return}
                signed,e:=transportgeneration.SignBatchInventory(transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:sourceID,EnvelopeID:sessionID,Batches:shard},batchLeaf,batchKey)
                if e!=nil{result.err=e;return}
                session,e:=transportgeneration.NewRollingSenderSession(signed)
                if e!=nil{result.err=e;return}
                result.err=transportgeneration.SendRollingSession(conn,conn,session,1<<30,func(entry transportgeneration.BatchInventoryEntry)(io.ReadCloser,io.ReadCloser,error){
                    result.opened++
                    pair:=paths[entry.BatchID]
                    m,e:=os.Open(pair[0])
                    if e!=nil{return nil,nil,e}
                    d,e:=os.Open(pair[1])
                    if e!=nil{_ = m.Close();return nil,nil,e}
                    return m,d,nil
                },func(ack transportgeneration.RollingBatchReply)error{result.acked++;return nil})
            }()
        }
        acked,opened:=0,0
        for i:=0;i<workers;i++{
            result:=<-sent
            if result.err!=nil{t.Fatal(result.err)}
            acked+=result.acked;opened+=result.opened
        }
        for i:=0;i<workers;i++{if e:=<-done;e!=nil{t.Fatal(e)}}
        elapsed:=time.Since(start)
        if retry{
            if acceptedRetries!=uint64(batches)||acceptedRecords!=0||acceptedBatches!=0{t.Fatal("incorrect retry totals")}
        }else if acceptedBatches!=uint64(batches)||acceptedRecords!=totalRecords||acceptedRetries!=0{t.Fatalf("incorrect fresh totals batches=%d records=%d retries=%d",acceptedBatches,acceptedRecords,acceptedRetries)}
        if acked!=batches||(!retry&&opened!=batches)||(retry&&opened!=0){t.Fatalf("unexpected ack/open counts: %d/%d",acked,opened)}
        t.Logf("ROLLING_NATIVE_PASS real=%t retry=%t sessions=%d batches=%d records=%d bytes=%d opened=%d elapsed=%s logical_records_per_second=%.0f",corpus!="",retry,workers,batches,totalRecords,totalBytes,opened,elapsed,float64(totalRecords)/elapsed.Seconds())
    }
    send("native-first",false)
    if err=prepareRollingListener(&config);err!=nil{t.Fatal(err)}
    send("native-retry",true)
    ledger,err:=generationrecorder.NewRollingRecordedLedger(recorded)
    if err!=nil{t.Fatal(err)}
    q,err:=generationrecorder.OpenRollingReadyQueue(ledger)
    if err!=nil{t.Fatal(err)}
    names,err:=q.Names(batches)
    if err!=nil||len(names)!=batches{t.Fatalf("READY inventory: %v",err)}
    for _,entry:=range entries{if _,err=os.Stat(paths[entry.BatchID][1]);err!=nil{t.Fatal("test sender original removed",err)}}
}


// Read-only lab replay of actual retained legacy receiver cache pairs.
// No re-signing of production authority: the test session uses its
// generated test source/certificates and isolated temporary roots.
// Original data hashes come from collector manifests and are verified
// while streaming. No copies of the source corpus are prepared.
func rollingNativeRealCorpus(t *testing.T,root string,limit int)([]transportgeneration.BatchInventoryEntry,map[string][2]string,map[string]uint64){
    t.Helper()
    if !filepath.IsAbs(root)||filepath.Clean(root)!=root{t.Fatal("real corpus requires absolute clean cache root")}
    resolved,err:=filepath.EvalSymlinks(root)
    if err!=nil||resolved!=root{t.Fatal("real corpus root must not traverse symlinks",err)}
    dirs,err:=os.ReadDir(root)
    if err!=nil{t.Fatal(err)}
    entries:=make([]transportgeneration.BatchInventoryEntry,0,limit)
    paths:=make(map[string][2]string)
    counts:=make(map[string]uint64)
    var total uint64
    for _,dir:=range dirs{
        if !dir.IsDir()||!strings.HasPrefix(dir.Name(),"receipt-"){continue}
        base:=filepath.Join(root,dir.Name())
        marker,err:=os.Lstat(filepath.Join(base,"verified.json"))
        if err!=nil||!marker.Mode().IsRegular(){continue}
        objects,err:=os.ReadDir(base)
        if err!=nil{t.Fatal(err)}
        for _,object:=range objects{
            if !strings.HasPrefix(object.Name(),"batch-")||!strings.HasSuffix(object.Name(),".manifest"){continue}
            mp:=filepath.Join(base,object.Name())
            dp:=filepath.Join(base,strings.TrimSuffix(object.Name(),".manifest")+".data")
            st,err:=os.Lstat(mp)
            if err!=nil||!st.Mode().IsRegular()||st.Size()<1||st.Size()>1<<20{t.Fatal("unsafe source manifest",mp,err)}
            raw,err:=os.ReadFile(mp)
            if err!=nil||int64(len(raw))!=st.Size(){t.Fatal("source manifest changed",mp,err)}
            var m spool.Manifest
            if err=json.Unmarshal(raw,&m);err!=nil{t.Fatal(err)}
            if m.Version!=spool.ManifestVersion||m.BatchID==""||m.DataBytes<1||m.RecordCount<1{t.Fatal("invalid source manifest",mp)}
            if _,seen:=paths[m.BatchID];seen{continue}
            if uint64(m.DataBytes)>512<<20{t.Logf("skip source batch over 512m: %s",m.BatchID);continue}
            st,err=os.Lstat(dp)
            if err!=nil||!st.Mode().IsRegular()||st.Size()!=m.DataBytes{t.Fatal("source data size or type mismatch",dp,err)}
            n:=uint64(m.DataBytes)+uint64(len(raw))
            if n>75<<30-total{break}
            h:=sha256.Sum256(raw)
            entries=append(entries,transportgeneration.BatchInventoryEntry{BatchID:m.BatchID,DataBytes:uint64(m.DataBytes),DataSHA256:m.DataSHA256,ManifestBytes:uint64(len(raw)),ManifestSHA256:hex.EncodeToString(h[:])})
            paths[m.BatchID]=[2]string{mp,dp}
            counts[m.BatchID]=uint64(m.RecordCount)
            total+=n
            if len(entries)==limit{return entries,paths,counts}
        }
    }
    if len(entries)==0{t.Fatal("no eligible retained collector batch pairs")}
    return entries,paths,counts
}
