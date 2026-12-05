package firewall

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/lock"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// chainSpecs are the base chains of the table.
var chainSpecs = []struct {
	name string
	typ  nftables.ChainType
	hook *nftables.ChainHook
	prio *nftables.ChainPriority
}{
	{chainPrerouting, nftables.ChainTypeNAT, nftables.ChainHookPrerouting, nftables.ChainPriorityNATDest},
	{chainOutput, nftables.ChainTypeNAT, nftables.ChainHookOutput, nftables.ChainPriorityNATDest},
	{chainPostrouting, nftables.ChainTypeNAT, nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource},
	{chainInput, nftables.ChainTypeFilter, nftables.ChainHookInput, nftables.ChainPriorityFilter},
}

func (m *Manager) setup() error {
	_, subnet, err := net.ParseCIDR(paths.Subnet)
	if err != nil {
		return fmt.Errorf("firewall: subnet %s: %w", paths.Subnet, err)
	}
	l, err := lockFirewall()
	if err != nil {
		return err
	}
	defer l.Release()
	c, err := nftables.New()
	if err != nil {
		return fmt.Errorf("firewall: netlink: %w", err)
	}
	rs, err := m.load(c)
	if err != nil {
		return err
	}
	withCT := true
	err = m.writeBase(c, rs, subnet, true)
	if err != nil && missingKernelSupport(err) {
		// ct (nft_ct) unavailable: no hairpin, no input guard, and so
		// no route_localnet (see the package comment).
		withCT = false
		err = m.writeBase(c, rs, subnet, false)
	}
	if err != nil {
		return fmt.Errorf("firewall: set up table %s: %w", m.table, err)
	}
	if !withCT {
		return nil
	}
	p := filepath.Join("/proc/sys/net/ipv4/conf", paths.BridgeName, "route_localnet")
	if err := os.WriteFile(p, []byte("1"), 0o644); err != nil {
		return fmt.Errorf("firewall: enable route_localnet on %s (is the bridge set up?): %w", paths.BridgeName, err)
	}
	return nil
}

// writeBase creates the table and its chains if missing and replaces the
// base rules, in one batch.
func (m *Manager) writeBase(c *nftables.Conn, rs *ruleset, subnet *net.IPNet, withCT bool) error {
	table := c.AddTable(&nftables.Table{Name: m.table, Family: nftables.TableFamilyIPv4})
	chains := make(map[string]*nftables.Chain)
	for _, s := range chainSpecs {
		chains[s.name] = c.AddChain(&nftables.Chain{
			Name: s.name, Table: table, Type: s.typ, Hooknum: s.hook, Priority: s.prio,
		})
	}
	for _, r := range rs.rules {
		if decodeUserData(r.UserData) == baseTag {
			if err := c.DelRule(r); err != nil {
				return err
			}
		}
	}
	for _, s := range baseRules(subnet, paths.BridgeName, withCT) {
		c.AddRule(&nftables.Rule{Table: table, Chain: chains[s.chain], Exprs: s.exprs, UserData: encodeUserData(baseTag)})
	}
	return c.Flush()
}

func (m *Manager) publish(id, containerIP string, ports []types.PortMapping) error {
	if err := validateID(id); err != nil {
		return err
	}
	ip := net.ParseIP(containerIP).To4()
	if ip == nil {
		return fmt.Errorf("firewall: container IP %q is not an IPv4 address", containerIP)
	}
	ports, err := normalizePorts(ports)
	if err != nil || len(ports) == 0 {
		return err
	}
	if p, dup := findConflict(id, ports, nil); dup {
		return allocatedError(p)
	}

	l, err := lockFirewall()
	if err != nil {
		return err
	}
	defer l.Release()
	c, err := nftables.New()
	if err != nil {
		return fmt.Errorf("firewall: netlink: %w", err)
	}
	rs, err := m.load(c)
	if err != nil {
		return err
	}
	if rs.chains[chainPrerouting] == nil || rs.chains[chainOutput] == nil {
		return fmt.Errorf("firewall: table %s is not set up (call Setup first)", m.table)
	}
	if p, taken := findConflict(id, ports, rs.tags()); taken {
		return allocatedError(p)
	}

	old := rs.rulesOf(id)
	err = m.writePublish(c, rs, old, id, ip, ports, []localDest{{}})
	if err != nil && missingKernelSupport(err) {
		// fib (nft_fib_ipv4) unavailable: match the host's addresses.
		var dests []localDest
		if dests, err = hostDests(); err == nil {
			err = m.writePublish(c, rs, old, id, ip, ports, dests)
		}
	}
	if err != nil {
		return fmt.Errorf("firewall: publish ports of %s: %w", id, err)
	}
	return nil
}

// writePublish replaces the rules old of container id by DNAT rules for
// ports in prerouting and output, one per mapping and destination match,
// in one batch.
func (m *Manager) writePublish(c *nftables.Conn, rs *ruleset, old []*nftables.Rule, id string, ip net.IP,
	ports []types.PortMapping, dests []localDest) error {
	for _, r := range old {
		if err := c.DelRule(r); err != nil {
			return err
		}
	}
	n := 0
	for _, p := range ports {
		ud := encodeUserData(portTag{ID: id, Protocol: p.Protocol, HostPort: p.HostPort}.String())
		for _, d := range dests {
			for _, ch := range []string{chainPrerouting, chainOutput} {
				chain := rs.chains[ch]
				c.AddRule(&nftables.Rule{Table: chain.Table, Chain: chain, Exprs: dnatExprs(d, p, ip), UserData: ud})
				n++
			}
		}
	}
	err := c.Flush()
	if err != nil && m.committed(c, id, old, n) {
		// google/nftables matches one reply per message; when the kernel's
		// echo of many new rules spans several netlink messages, it
		// reports an error for a batch that was applied. The batch is
		// atomic: the kernel state tells.
		return nil
	}
	return err
}

// committed reports whether the kernel holds exactly want rules of id and
// none of old, i.e. whether a publish batch was applied.
func (m *Manager) committed(c *nftables.Conn, id string, old []*nftables.Rule, want int) bool {
	rs, err := m.load(c)
	if err != nil {
		return false
	}
	gone := make(map[uint64]bool, len(old))
	for _, r := range old {
		gone[r.Handle] = true
	}
	cur := rs.rulesOf(id)
	for _, r := range cur {
		if gone[r.Handle] {
			return false
		}
	}
	return len(cur) == want
}

func (m *Manager) unpublish(id string) error {
	if err := validateID(id); err != nil {
		return err
	}
	l, err := lockFirewall()
	if err != nil {
		return err
	}
	defer l.Release()
	c, err := nftables.New()
	if err != nil {
		return fmt.Errorf("firewall: netlink: %w", err)
	}
	rs, err := m.load(c)
	if err != nil {
		return err
	}
	rules := rs.rulesOf(id)
	if len(rules) == 0 {
		return nil
	}
	for _, r := range rules {
		if err := c.DelRule(r); err != nil {
			return fmt.Errorf("firewall: unpublish %s: %w", id, err)
		}
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("firewall: unpublish %s: %w", id, err)
	}
	return nil
}

// ruleset is the content of the table in the kernel; empty if the table
// has no chain (or does not exist).
type ruleset struct {
	chains map[string]*nftables.Chain
	rules  []*nftables.Rule
}

func (m *Manager) load(c *nftables.Conn) (*ruleset, error) {
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return nil, fmt.Errorf("firewall: list chains: %w", err)
	}
	rs := &ruleset{chains: make(map[string]*nftables.Chain)}
	for _, ch := range chains {
		if ch.Table == nil || ch.Table.Name != m.table {
			continue
		}
		rules, err := c.GetRules(ch.Table, ch)
		if err != nil {
			return nil, fmt.Errorf("firewall: list rules of %s/%s: %w", m.table, ch.Name, err)
		}
		for _, r := range rules {
			r.Table, r.Chain = ch.Table, ch
		}
		rs.chains[ch.Name] = ch
		rs.rules = append(rs.rules, rules...)
	}
	return rs, nil
}

// tags returns the tag of every rule.
func (rs *ruleset) tags() []string {
	out := make([]string, len(rs.rules))
	for i, r := range rs.rules {
		out[i] = decodeUserData(r.UserData)
	}
	return out
}

// rulesOf returns the rules tagged for container id.
func (rs *ruleset) rulesOf(id string) []*nftables.Rule {
	var out []*nftables.Rule
	for _, r := range rs.rules {
		if t, ok := parsePortTag(decodeUserData(r.UserData)); ok && t.ID == id {
			out = append(out, r)
		}
	}
	return out
}

// hostDests matches each IPv4 address the host has now.
func hostDests() ([]localDest, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list host addresses: %w", err)
	}
	var dests []localDest
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			dests = append(dests, localDest{addr: n.IP.To4()})
		}
	}
	if len(dests) == 0 {
		return nil, errors.New("no IPv4 address on the host")
	}
	return dests, nil
}

// missingKernelSupport reports whether a batch failed because the kernel
// lacks an expression type (module missing and not loadable).
func missingKernelSupport(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP)
}

// lockFirewall serialises the changes to the table.
func lockFirewall() (*lock.Lock, error) {
	dir := paths.NetworkDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("firewall: %w", err)
	}
	return lock.Acquire(filepath.Join(dir, "firewall.lock"))
}
