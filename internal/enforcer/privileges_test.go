package enforcer

import (
	"runtime"
	"strings"
	"testing"
)

func TestCheckCapEff(t *testing.T) {
	// Bit 12 (CAP_NET_ADMIN) set: 0x1000.
	if err := checkCapEff([]byte("Name:\t1\nCapEff:\t0000000000001000\n")); err != nil {
		t.Fatalf("checkCapEff with CAP_NET_ADMIN = %v, want nil", err)
	}
	if err := checkCapEff([]byte("CapEff:\t0000000000000000\n")); err == nil || !strings.Contains(err.Error(), "CAP_NET_ADMIN") {
		t.Fatalf("checkCapEff without CAP_NET_ADMIN = %v, want CAP_NET_ADMIN error", err)
	}
	if err := checkCapEff([]byte("CapEff:\tzzzz\n")); err == nil || !strings.Contains(err.Error(), "parse CapEff") {
		t.Fatalf("checkCapEff malformed = %v, want parse error", err)
	}
	if err := checkCapEff([]byte("Name:\t1\n")); err == nil || !strings.Contains(err.Error(), "CapEff not found") {
		t.Fatalf("checkCapEff missing = %v, want not found error", err)
	}
}

func TestCheckNetworkPrivilegesOnNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux check not applicable on Linux")
	}
	err := CheckNetworkPrivileges()
	if err == nil || !strings.Contains(err.Error(), "requires Linux") {
		t.Fatalf("CheckNetworkPrivileges on %s = %v, want requires Linux error", runtime.GOOS, err)
	}
}
