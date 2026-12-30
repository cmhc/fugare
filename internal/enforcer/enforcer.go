// Package enforcer provides the agent-side firewall enforcement abstraction.
//
// It supports three backends: a pure-Go nftables netlink backend on Linux, an
// "nft -j" CLI fallback that works on any platform with the nft binary, and an
// in-memory backend intended for tests and local development. All backends
// manage only the independent "table inet fugare" table and ban entries always
// carry an expiry.
package enforcer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

// Modes accepted by New. ModeAuto selects nftables first and falls back to
// nft-json.
const (
	ModeAuto     = "auto"
	ModeNftables = protocol.EnforcerNftables
	ModeNftJSON  = protocol.EnforcerNftJSON
	ModeMemory   = protocol.EnforcerMemory
)

// nftables object names managed by the enforcer. No other table is ever
// modified or deleted.
const (
	TableName     = "fugare"
	SetBlockedV4  = "blocked_v4"
	SetBlockedV6  = "blocked_v6"
	ChainInput    = "input"
	ChainForward  = "forward"
	ChainPriority = -10
)

// Sentinel errors returned by the package.
var (
	// ErrUnsupported is returned when the requested backend is not available
	// on this platform or in this environment (for example nftables on
	// non-Linux, a missing nft binary, or no usable auto-selected backend).
	ErrUnsupported = errors.New("enforcer: unsupported enforcer backend")
	// ErrInvalidMode is returned by New for an unknown mode string.
	ErrInvalidMode = errors.New("enforcer: invalid enforcer mode")
	// ErrClosed is returned after Close has been called.
	ErrClosed = errors.New("enforcer: enforcer is closed")
	// ErrInvalidIP is returned when an IP address is not a strict IPv4 or IPv6
	// address.
	ErrInvalidIP = errors.New("enforcer: invalid IP address")
	// ErrInvalidTimeout is returned when a ban timeout is not positive.
	ErrInvalidTimeout = errors.New("enforcer: ban timeout must be positive")
	// ErrProtectedIP is returned when a ban targets an address that must never
	// be blocked by the firewall, such as loopback, private, link-local,
	// multicast, reserved, or unspecified addresses.
	ErrProtectedIP = errors.New("enforcer: IP address is protected from banning")
)

const probeTimeout = 10 * time.Second

// Enforcer manages a set of accounts that are temporarily banned at the
// firewall level. Implementations are safe for concurrent use.
type Enforcer interface {
	// Ensure idempotently creates or reconciles the managed firewall objects.
	Ensure(ctx context.Context) error
	// Ban blocks ip for timeout. Banning an already-banned IP refreshes its
	// expiry. The zero or negative timeout is rejected.
	Ban(ctx context.Context, ip string, timeout time.Duration) error
	// Unban removes ip from the block list. It is idempotent for absent IPs.
	Unban(ctx context.Context, ip string) error
	// List returns the sorted canonical IP addresses currently banned.
	List(ctx context.Context) ([]string, error)
	// Mode reports the backend mode using protocol.Enforcer* values.
	Mode() string
	// Close releases backend resources. It is idempotent.
	Close() error
}

// Deleter is optionally implemented by backends that can remove their managed
// table. Delete only removes the enforcer's own table inet fugare.
type Deleter interface {
	Delete(ctx context.Context) error
}

// Runner executes an nft command. ExecRunner is used by default; tests can
// inject a fake implementation.
type Runner interface {
	// Run executes argv (argv[0] is the nft binary) with optional stdin and
	// returns standard output.
	Run(ctx context.Context, argv []string, stdin []byte) ([]byte, error)
}

type config struct {
	clock           func() time.Time
	runner          Runner
	nftBinary       string
	probeNftables   func(context.Context) error
	nftablesFactory func(config) (Enforcer, error)
}

// Option configures enforcer construction.
type Option func(*config)

// WithClock injects the clock used by the memory backend.
func WithClock(clock func() time.Time) Option {
	return func(c *config) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithRunner injects the command runner used by the nft-json backend. When a
// runner is provided, New does not probe PATH for the nft binary.
func WithRunner(runner Runner) Option {
	return func(c *config) {
		if runner != nil {
			c.runner = runner
		}
	}
}

// WithNftBinary overrides the nft executable name or path used by the nft-json
// backend. The default is "nft".
func WithNftBinary(path string) Option {
	return func(c *config) {
		if strings.TrimSpace(path) != "" {
			c.nftBinary = path
		}
	}
}

func withNftablesProbe(fn func(context.Context) error) Option {
	return func(c *config) {
		c.probeNftables = fn
	}
}

func withNftablesFactory(fn func(config) (Enforcer, error)) Option {
	return func(c *config) {
		c.nftablesFactory = fn
	}
}

func newConfig(opts ...Option) config {
	cfg := config{clock: time.Now, nftBinary: "nft"}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.clock == nil {
		cfg.clock = time.Now
	}
	if strings.TrimSpace(cfg.nftBinary) == "" {
		cfg.nftBinary = "nft"
	}
	return cfg
}

// New constructs an Enforcer for mode. Supported modes are "memory",
// "nftables", "nft-json", "auto" (and the empty string, treated as "auto").
//
// With the auto mode, nftables is tried first on Linux (probing it by calling
// Ensure); if that is unsupported or fails, the nft-json fallback is tried and
// probed the same way. On non-Linux platforms nftables reports ErrUnsupported
// and auto selects nft-json when available.
func New(mode string, opts ...Option) (Enforcer, error) {
	cfg := newConfig(opts...)
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = ModeAuto
	}
	switch m {
	case ModeMemory:
		return newMemory(cfg), nil
	case ModeNftables:
		return newNftablesBackend(cfg)
	case ModeNftJSON:
		return newNftJSON(cfg)
	case ModeAuto:
		return newAuto(cfg)
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidMode, mode)
	}
}

func newNftablesBackend(cfg config) (Enforcer, error) {
	if cfg.nftablesFactory != nil {
		return cfg.nftablesFactory(cfg)
	}
	return newNftables(cfg)
}

func newAuto(cfg config) (Enforcer, error) {
	nftErr := error(nil)
	enf, err := newNftablesBackend(cfg)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
		if cfg.probeNftables != nil {
			err = cfg.probeNftables(ctx)
		} else {
			err = enf.Ensure(ctx)
		}
		cancel()
		if err == nil {
			return enf, nil
		}
		_ = enf.Close()
	}
	if err != nil {
		nftErr = err
	}

	jsonEnf, jsonErr := newNftJSON(cfg)
	if jsonErr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
		probeErr := jsonEnf.Ensure(ctx)
		cancel()
		if probeErr == nil {
			return jsonEnf, nil
		}
		_ = jsonEnf.Close()
		jsonErr = probeErr
	}
	return nil, fmt.Errorf("%w: no usable backend (nftables: %v; nft-json: %v)", ErrUnsupported, nftErr, jsonErr)
}

// normalizeIP parses a strict IP address and returns its canonical form, with
// IPv4-mapped IPv6 addresses normalized to IPv4.
func normalizeIP(ip string) (netip.Addr, error) {
	addr, err := protocol.ParseIP(strings.TrimSpace(ip))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %q", ErrInvalidIP, ip)
	}
	return addr, nil
}

// validateBanIP rejects addresses that must never be blocked at the firewall
// level. This is a defense-in-depth check independent of rule-engine and center
// whitelists, so even a corrupted decision or set entry can never ban loopback,
// private, link-local, multicast, reserved, or unspecified addresses.
func validateBanIP(addr netip.Addr) error {
	if isProtectedAddr(addr) {
		return fmt.Errorf("%w: %s", ErrProtectedIP, addr)
	}
	return nil
}

func isProtectedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		// 0.0.0.0/8 "this network" and 240.0.0.0/4 reserved/broadcast.
		if b[0] == 0 || b[0] >= 240 {
			return true
		}
	}
	return false
}

func ipSetName(addr netip.Addr) string {
	if addr.Is4() {
		return SetBlockedV4
	}
	return SetBlockedV6
}

func ipKeyBytes(addr netip.Addr) []byte {
	if addr.Is4() {
		b := addr.As4()
		return b[:]
	}
	b := addr.As16()
	return b[:]
}

func checkCtx(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}
