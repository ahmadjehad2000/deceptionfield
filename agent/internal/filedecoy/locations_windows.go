package filedecoy

import "strings"

// documentsDir is the public Documents folder.
const documentsDir = `C:\Users\Public\Documents`

// pathKey compares paths the way the file system does: without case.
func pathKey(p string) string { return strings.ToLower(p) }
