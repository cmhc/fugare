//go:build linux

package enforcer

import (
	"testing"

	"github.com/google/nftables"
)

func TestNftablesBlockedSetDefinition(t *testing.T) {
	v4 := newBlockedSet(&nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}, SetBlockedV4, false)
	if v4.Interval {
		t.Fatal("blocked_v4 must not be an interval set")
	}
	if !v4.HasTimeout {
		t.Fatal("blocked_v4 must support timeouts")
	}
	if v4.KeyType != nftables.TypeIPAddr {
		t.Fatalf("blocked_v4 key type = %v, want ipv4_addr", v4.KeyType)
	}

	v6 := newBlockedSet(&nftables.Table{Family: nftables.TableFamilyINet, Name: TableName}, SetBlockedV6, true)
	if v6.Interval {
		t.Fatal("blocked_v6 must not be an interval set")
	}
	if !v6.HasTimeout {
		t.Fatal("blocked_v6 must support timeouts")
	}
	if v6.KeyType != nftables.TypeIP6Addr {
		t.Fatalf("blocked_v6 key type = %v, want ipv6_addr", v6.KeyType)
	}
}
