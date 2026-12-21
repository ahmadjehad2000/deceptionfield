package filedecoy

// documentsDir is the conventional shared folder.
const documentsDir = "/srv/share"

// createDocuments: most Linux hosts have /srv but no /srv/share, so the agent
// makes the folder rather than fail every documents item (WIRE-003).
const createDocuments = true

func pathKey(p string) string { return p }
