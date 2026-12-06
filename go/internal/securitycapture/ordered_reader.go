// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.
package securitycapture

import "errors"

// OrderedReader is an ephemeral single-owner traversal of immutable raw
// segments. It is not a durable processing checkpoint or release proof.
// The caller must hold the existing cleanup read guard for its entire
// lifetime in bounded mode. A new traversal independently validates its
// supplied start. Every successor still undergoes full segment digest,
// sequence, previous hash, event identity and bookmark verification.
// There is no externally writable verified cursor.
type OrderedReader struct{
 store *Store
 cursor Cursor
 verified bool
 failed bool
}

func(s *Store) NewOrderedReader(start Cursor)*OrderedReader{
 return &OrderedReader{store:s,cursor:start}
}

func(r *OrderedReader) Next()(Segment,Cursor,bool,error){
 if r==nil||r.store==nil||r.failed{return Segment{},Cursor{},false,errors.New("Security ordered reader unavailable")}
 seg,next,ok,err:=r.store.readNext(r.cursor,r.verified)
 if err!=nil{r.failed=true;return Segment{},r.cursor,false,err}
 r.verified=true
 if ok{r.cursor=next}
 return seg,next,ok,nil
}
