//go:build !windows

package crumbs

// SystemRegistry is nil: saved sessions in the registry are Windows only.
func SystemRegistry() Registry { return nil }
