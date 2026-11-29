// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package rooteval

import "testing"

func TestTraversalOutcomeRejectsMissingOrPartialEvidence(t *testing.T){
    complete:=Progress{Head:100,Tail:100,Entries:12,FileObservations:12,BatchCount:2}
    if got:=TraversalOutcome(complete);got!="TraversalCompleted"{t.Fatalf("complete work=%s",got)}
    changes:=[]struct{name string;modify func(*Progress)}{
        {"outstanding-tasks",func(p *Progress){p.Head--}},
        {"no-items",func(p *Progress){p.Entries=0}},
        {"no-file-evidence",func(p *Progress){p.FileObservations=0}},
        {"no-verified-batch",func(p *Progress){p.BatchCount=0}},
        {"collection-error",func(p *Progress){p.CollectionErrors++}},
        {"hash-error",func(p *Progress){p.HashErrors++}},
        {"partial-object",func(p *Progress){p.IncompleteObservations++}},
    }
    for _,tc:=range changes{
        t.Run(tc.name,func(t *testing.T){
            p:=complete
            tc.modify(&p)
            if got:=TraversalOutcome(p);got!="Partial"{t.Fatalf("unknown or partial evidence=%s",got)}
        })
    }
}
