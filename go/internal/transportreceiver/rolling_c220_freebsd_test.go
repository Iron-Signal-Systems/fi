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
    "fmt"
    "io"
    "math/big"
    "net"
    "os"
    "path/filepath"
    "strconv"
    "testing"
    "time"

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
    for i:=0;i<batches;i++{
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
    }
    listener,err:=net.Listen("tcp","127.0.0.1:0")
    if err!=nil{t.Fatal(err)}
    defer listener.Close()
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    roots:=x509.NewCertPool();roots.AddCert(root)
    send:=func(envelope string,retry bool){
        t.Helper()
        done:=make(chan error,1)
        go func(){
            conn,e:=listener.Accept()
            if e!=nil{done<-e;return}
            result,e:=receiveConnection(ctx,config,newServerTLSConfig(config),conn)
            if e==nil{
                if retry&&result.RollingRetryBatches!=uint64(batches){e=fmt.Errorf("retry count %d",result.RollingRetryBatches)}
                if !retry&&(result.RollingNewBatches!=uint64(batches)||result.RollingNewRecords!=uint64(batches)*uint64(records)){e=fmt.Errorf("incorrect new counts %+v",result)}
            }
            done<-e
        }()
        dialer:=&net.Dialer{Timeout:10*time.Second}
        conn,err:=tls.DialWithDialer(dialer,"tcp",listener.Addr().String(),&tls.Config{RootCAs:roots,ServerName:serverName,Certificates:[]tls.Certificate{{Certificate:[][]byte{clientLeaf.Raw},PrivateKey:clientKey,Leaf:clientLeaf}},MinVersion:tls.VersionTLS12})
        if err!=nil{t.Fatal(err)}
        defer conn.Close()
        _=conn.SetDeadline(time.Now().Add(10*time.Minute))
        signed,err:=transportgeneration.SignBatchInventory(transportgeneration.BatchInventory{Version:transportgeneration.BatchInventoryVersion,SourceID:sourceID,EnvelopeID:envelope,Batches:entries},batchLeaf,batchKey)
        if err!=nil{t.Fatal(err)}
        session,err:=transportgeneration.NewRollingSenderSession(signed)
        if err!=nil{t.Fatal(err)}
        acked,opened:=0,0
        start:=time.Now()
        err=transportgeneration.SendRollingSession(conn,conn,session,1<<30,func(entry transportgeneration.BatchInventoryEntry)(io.ReadCloser,io.ReadCloser,error){
            opened++
            m,e:=os.Open(filepath.Join(frozen,"batch-"+entry.BatchID+".manifest.json"))
            if e!=nil{return nil,nil,e}
            d,e:=os.Open(filepath.Join(frozen,"batch-"+entry.BatchID+".jsonl"))
            if e!=nil{_ = m.Close();return nil,nil,e}
            return m,d,nil
        },func(ack transportgeneration.RollingBatchReply)error{acked++;return nil})
        if err!=nil{t.Fatal(err)}
        if err=<-done;err!=nil{t.Fatal(err)}
        elapsed:=time.Since(start)
        if acked!=batches||(!retry&&opened!=batches)||(retry&&opened!=0){t.Fatalf("unexpected ack/open counts: %d/%d",acked,opened)}
        t.Logf("ROLLING_NATIVE_PASS retry=%t batches=%d records=%d opened=%d elapsed=%s logical_records_per_second=%.0f",retry,batches,batches*records,opened,elapsed,float64(batches*records)/elapsed.Seconds())
    }
    send("native-first",false)
    // Reopen fresh coordinator on exactly the same durable roots.
    if err=prepareRollingListener(&config);err!=nil{t.Fatal(err)}
    send("native-retry",true)
    ledger,err:=generationrecorder.NewRollingRecordedLedger(recorded)
    if err!=nil{t.Fatal(err)}
    q,err:=generationrecorder.OpenRollingReadyQueue(ledger)
    if err!=nil{t.Fatal(err)}
    names,err:=q.Names(batches)
    if err!=nil||len(names)!=batches{t.Fatalf("READY inventory: %v",err)}
    for _,entry:=range entries{if _,err=os.Stat(filepath.Join(frozen,"batch-"+entry.BatchID+".jsonl"));err!=nil{t.Fatal("test sender original removed",err)}}
}
