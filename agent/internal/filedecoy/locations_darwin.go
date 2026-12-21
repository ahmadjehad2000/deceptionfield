package filedecoy

// documentsDir is the folder every local user shares.
const documentsDir = "/Users/Shared"

// createDocuments: the folder is always there on this OS, or unknown.
const createDocuments = false

// pathKey keeps case: APFS may be case-sensitive, so an open is matched only
// on the exact path the agent wrote.
func pathKey(p string) string { return p }
