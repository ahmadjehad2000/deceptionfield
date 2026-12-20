//go:build !windows && !darwin && !(linux && (amd64 || arm64))

package filedecoy

// NewWatcher returns this OS's open watcher: there is none, so it reports
// unavailable and the agent detects drift only. fanotify is used only on
// 64-bit little-endian Linux, where its mark call takes the mask in one
// register.
func NewWatcher(*Manager) Watcher { return newUnsupportedWatcher() }
