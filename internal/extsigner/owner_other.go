//go:build !unix

package extsigner

import "io/fs"

// checkOwner は、Unix 以外（対象外の OS）では所有者を確かめない。
func checkOwner(string, fs.FileInfo) error { return nil }
