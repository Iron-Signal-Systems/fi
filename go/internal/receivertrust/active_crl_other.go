//go:build !freebsd

package receivertrust

func activeCRLPath(path string)(string,error){return path,nil}
