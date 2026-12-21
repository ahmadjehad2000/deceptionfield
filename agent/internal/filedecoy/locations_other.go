//go:build !windows && !linux && !darwin

package filedecoy

// documentsDir is unknown here, so documents placements fail with a reason.
const documentsDir = ""

// createDocuments: the folder is always there on this OS, or unknown.
const createDocuments = false

func pathKey(p string) string { return p }
