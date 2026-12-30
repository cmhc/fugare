package enforcer

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
)

const capNetAdminBit = 12

// CheckNetworkPrivileges requires Linux and effective root or CAP_NET_ADMIN,
// which the packet-filter enforcement backends need to manage nftables.
func CheckNetworkPrivileges() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("agent with nftables enforcement requires Linux (current OS %s); use enforcer=memory for local development", runtime.GOOS)
	}
	if os.Geteuid() == 0 {
		return nil
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("agent requires root or CAP_NET_ADMIN: read /proc/self/status: %w", err)
	}
	return checkCapEff(data)
}

func checkCapEff(status []byte) error {
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		caps, err := strconv.ParseUint(raw, 16, 64)
		if err != nil {
			return fmt.Errorf("agent requires root or CAP_NET_ADMIN: parse CapEff %q: %w", raw, err)
		}
		if caps&(uint64(1)<<capNetAdminBit) != 0 {
			return nil
		}
		return errors.New("agent requires root or CAP_NET_ADMIN to manage nftables")
	}
	return errors.New("agent requires root or CAP_NET_ADMIN: CapEff not found in /proc/self/status")
}
