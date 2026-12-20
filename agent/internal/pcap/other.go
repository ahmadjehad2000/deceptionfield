//go:build !linux && !darwin && !windows

package pcap

func newBackend() (Backend, error) { return nil, ErrNoBackend }

func probe() (string, bool, error) { return "none", false, ErrNoBackend }
