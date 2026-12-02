// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package rooteval

// TraversalOutcome is the sole local baseline traversal completeness rule
// shared by governed-root and server-wide evidence workers. It does NOT claim
// downstream sender delivery, SoR acceptance, file safety, or point-in-time
// state. Any missing, partial, or unsettled observation means incomplete.
func TraversalOutcome(progress Progress)string{
    if progress.Head<0||progress.Head!=progress.Tail||
        progress.Entries<=0||progress.FileObservations<=0||
        progress.BatchCount<=0||
        progress.CollectionErrors!=0||progress.HashErrors!=0||
        progress.IncompleteObservations!=0||progress.DelegatedNamespaces!=0{
        return "Partial"
    }
    return "TraversalCompleted"
}

// ServerTraversalOutcome applies only to the explicitly assigned server
// namespace. A delegated subtree is not a claim of its own collection.
func ServerTraversalOutcome(progress Progress)string{
 if progress.DelegatedNamespaces<0||progress.DelegatedNamespaces>progress.Entries{return "Partial"}
 progress.DelegatedNamespaces=0
 return TraversalOutcome(progress)
}
