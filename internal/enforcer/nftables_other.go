//go:build !linux

package enforcer

import "fmt"

// newNftables reports that the kernel nftables backend is only available on
// Linux. The memory and nft-json backends remain available on other systems.
func newNftables(cfg config) (Enforcer, error) {
	_ = cfg
	return nil, fmt.Errorf("%w: nftables backend requires Linux", ErrUnsupported)
}
