//go:build !darwin && !windows

package pcap

// WatchNeighbours is not used here: Linux decoy hosts read ARP and neighbour
// discovery from their own sockets.
func WatchNeighbours(name string, index int, deliver func(frame []byte)) (Neighbours, error) {
	return nil, ErrNoBackend
}
