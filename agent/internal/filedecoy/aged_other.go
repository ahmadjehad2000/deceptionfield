//go:build !linux && !darwin

package filedecoy

// ownLikeFolder does nothing here: on Windows the file inherits its folder's
// ACL as it is written.
func ownLikeFolder(name, dir string) {}
