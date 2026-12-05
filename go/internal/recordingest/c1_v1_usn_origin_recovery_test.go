//go:build fi_c1_sor_dev

package recordingest

import "testing"

func TestC1V1OriginAuthorityExactReceiptAndGeneration(t *testing.T){
    blocked:=c1ReadyGenerationKey{source:"server",generation:"blocked"}
    target:=c1ReadyGenerationKey{source:"server",generation:"origin"}
    a:=&c1V1OriginAuthority{blocked:blocked,target:target,blockedReceipt:"blockedSHA",targetReceipt:"originSHA"}
    if !a.permitsBlocked(blocked,"blockedSHA")||!a.permitsTarget(target,"originSHA"){
        t.Fatal("exact prerequisite or interrupted identity rejected")
    }
    if a.permitsBlocked(target,"originSHA")||a.permitsTarget(blocked,"blockedSHA")||
       a.permitsBlocked(blocked,"other")||a.permitsTarget(target,"other")||
       a.permitsTarget(c1ReadyGenerationKey{source:"another",generation:"origin"},"originSHA"){
        t.Fatal("origin recovery permitted an unrelated or altered receipt")
    }
}
