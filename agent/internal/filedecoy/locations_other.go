//go:build !windows && !linux && !darwin

package filedecoy

// documentsDir is unknown here, so documents placements fail with a reason.
const documentsDir = ""

func pathKey(p string) string { return p }
