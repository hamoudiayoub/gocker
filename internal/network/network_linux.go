package network

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/lock"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

const (
	// setupLockFile serialises Setup between processes.
	setupLockFile = "setup.lock"
	ipForwardPath = "/proc/sys/net/ipv4/ip_forward"
)

// Setup creates the bridge paths.BridgeName with paths.Gateway/16 if it is
// missing, brings it up and enables net.ipv4.ip_forward. Idempotent; safe to
// call before every Attach.
func (m *Manager) Setup() error {
	if err := os.MkdirAll(m.stateDir, 0o700); err != nil {
		return fmt.Errorf("network setup: create %s: %w", m.stateDir, err)
	}
	l, err := lock.Acquire(filepath.Join(m.stateDir, setupLockFile))
	if err != nil {
		return fmt.Errorf("network setup: %w", err)
	}
	defer l.Release()

	subnet, gateway := m.network()
	br, err := ensureBridge(paths.BridgeName, macFor(gateway))
	if err != nil {
		return err
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: gateway, Mask: subnet.Mask}}
	if err := netlink.AddrReplace(br, addr); err != nil {
		return fmt.Errorf("network setup: add %s to %s: %w", addr.IPNet, paths.BridgeName, err)
	}
	if err := netlink.LinkSetUp(br); err != nil {
		return fmt.Errorf("network setup: bring %s up: %w", paths.BridgeName, err)
	}
	if err := enableIPForward(); err != nil {
		return fmt.Errorf("network setup: %w", err)
	}
	return nil
}

// ensureBridge returns the bridge called name, creating it with MAC mac if
// it does not exist. A fixed MAC keeps the bridge's address stable when
// ports come and go (the kernel otherwise takes the lowest port MAC, which
// would leave stale gateway ARP entries in running containers).
func ensureBridge(name string, mac net.HardwareAddr) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err != nil && !isLinkNotFound(err) {
		return nil, fmt.Errorf("network setup: look up %s: %w", name, err)
	}
	if err != nil {
		la := netlink.NewLinkAttrs()
		la.Name = name
		la.HardwareAddr = mac
		// EEXIST: a concurrent Setup (another state root) created it first.
		if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: la}); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("network setup: create bridge %s: %w", name, err)
		}
		if link, err = netlink.LinkByName(name); err != nil {
			return nil, fmt.Errorf("network setup: look up %s: %w", name, err)
		}
	}
	if t := link.Type(); t != "bridge" {
		return nil, fmt.Errorf("network setup: %s exists and is a %s, not a bridge", name, t)
	}
	return link, nil
}

// enableIPForward sets net.ipv4.ip_forward to 1 (the host routes the
// containers' traffic).
func enableIPForward() error {
	if cur, err := os.ReadFile(ipForwardPath); err == nil && bytes.Equal(bytes.TrimSpace(cur), []byte("1")) {
		return nil
	}
	if err := os.WriteFile(ipForwardPath, []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("enable ip_forward: %w", err)
	}
	return nil
}

// Attach connects container id, whose init has host PID pid, to the bridge:
// allocate an IP, create the veth pair, move the peer into /proc/<pid>/ns/net,
// rename it eth0, assign the IP/16, bring lo and eth0 up and add the default
// route via the gateway. On failure nothing is left behind (veth deleted, IP
// released).
//
// The bridge must exist (Setup). Attaching an ID again replaces its veth.
func (m *Manager) Attach(id string, pid int) (_ *types.NetworkAttachment, err error) {
	hostName, err := hostVethName(id)
	if err != nil {
		return nil, fmt.Errorf("attach: %w", err)
	}
	peerName, err := peerTmpName(id)
	if err != nil {
		return nil, fmt.Errorf("attach: %w", err)
	}
	if pid <= 0 {
		return nil, fmt.Errorf("attach container %s: invalid pid %d", short(id), pid)
	}
	subnet, gateway := m.network()

	// The open namespace stays valid even if pid exits or is reused.
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		return nil, fmt.Errorf("attach container %s: open the network namespace of pid %d: %w", short(id), pid, err)
	}
	defer ns.Close()
	if err := checkNotOwnNetns(ns, pid); err != nil {
		return nil, fmt.Errorf("attach container %s: %w", short(id), err)
	}

	br, err := netlink.LinkByName(paths.BridgeName)
	if err != nil {
		if isLinkNotFound(err) {
			return nil, fmt.Errorf("attach container %s: bridge %s does not exist (network setup not done)", short(id), paths.BridgeName)
		}
		return nil, fmt.Errorf("attach container %s: look up %s: %w", short(id), paths.BridgeName, err)
	}
	if err := removeStaleVeth(hostName, id); err != nil {
		return nil, fmt.Errorf("attach container %s: %w", short(id), err)
	}

	ip, err := m.allocate(id)
	if err != nil {
		return nil, fmt.Errorf("attach container %s: %w", short(id), err)
	}
	created := false
	defer func() {
		if err == nil {
			return
		}
		errs := []error{err}
		if created {
			if derr := deleteHostVeth(hostName, id); derr != nil {
				errs = append(errs, fmt.Errorf("undo: %w", derr))
			}
		}
		if rerr := m.release(id); rerr != nil {
			errs = append(errs, fmt.Errorf("undo: %w", rerr))
		}
		err = errors.Join(errs...)
	}()

	la := netlink.NewLinkAttrs()
	la.Name = hostName
	la.Alias = vethAlias(id)
	veth := &netlink.Veth{LinkAttrs: la, PeerName: peerName, PeerHardwareAddr: macFor(ip)}
	if err := netlink.LinkAdd(veth); err != nil {
		return nil, fmt.Errorf("attach container %s: create veth pair %s/%s: %w", short(id), hostName, peerName, err)
	}
	created = true

	host, err := netlink.LinkByName(hostName)
	if err != nil {
		return nil, fmt.Errorf("attach container %s: look up %s: %w", short(id), hostName, err)
	}
	// The kernel may ignore an alias given at creation: set it again.
	if err := netlink.LinkSetAlias(host, vethAlias(id)); err != nil {
		return nil, fmt.Errorf("attach container %s: set the alias of %s: %w", short(id), hostName, err)
	}
	if err := netlink.LinkSetMaster(host, br); err != nil {
		return nil, fmt.Errorf("attach container %s: add %s to %s: %w", short(id), hostName, paths.BridgeName, err)
	}
	// Hairpin: traffic a container sends to itself through a published port
	// (DNAT on the host) comes back out of the port it came in on.
	if err := netlink.LinkSetHairpin(host, true); err != nil {
		return nil, fmt.Errorf("attach container %s: hairpin mode on %s: %w", short(id), hostName, err)
	}
	if err := netlink.LinkSetUp(host); err != nil {
		return nil, fmt.Errorf("attach container %s: bring %s up: %w", short(id), hostName, err)
	}

	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		return nil, fmt.Errorf("attach container %s: look up %s: %w", short(id), peerName, err)
	}
	if err := netlink.LinkSetNsFd(peer, int(ns)); err != nil {
		return nil, fmt.Errorf("attach container %s: move %s into the network namespace of pid %d: %w", short(id), peerName, pid, err)
	}
	if err := configureContainerSide(ns, peerName, ip, subnet.Mask, gateway); err != nil {
		return nil, fmt.Errorf("attach container %s: %w", short(id), err)
	}

	ones, _ := subnet.Mask.Size()
	return &types.NetworkAttachment{
		IP:        ip.String(),
		PrefixLen: ones,
		Gateway:   gateway.String(),
		HostVeth:  hostName,
	}, nil
}

// checkNotOwnNetns refuses to attach a process sharing this process's
// network namespace: renaming a link to eth0 or adding a default route
// there would reconfigure the host.
func checkNotOwnNetns(ns netns.NsHandle, pid int) error {
	self, err := netns.GetFromPath("/proc/self/ns/net")
	if err != nil {
		return fmt.Errorf("open own network namespace: %w", err)
	}
	defer self.Close()
	if ns.Equal(self) {
		return fmt.Errorf("pid %d shares the host network namespace", pid)
	}
	return nil
}

// configureContainerSide renames the peer to eth0, gives it ip/mask, brings
// it and lo up and adds the default route via gateway, inside ns. The
// netlink socket is opened in ns; no thread of this process stays there.
func configureContainerSide(ns netns.NsHandle, peerName string, ip net.IP, mask net.IPMask, gateway net.IP) error {
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("netlink socket in the container's network namespace: %w", err)
	}
	defer h.Close()

	link, err := h.LinkByName(peerName)
	if err != nil {
		return fmt.Errorf("look up %s in the container: %w", peerName, err)
	}
	if err := h.LinkSetName(link, containerIfName); err != nil {
		return fmt.Errorf("rename %s to %s: %w", peerName, containerIfName, err)
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: mask}}
	if err := h.AddrAdd(link, addr); err != nil {
		return fmt.Errorf("add %s to %s: %w", addr.IPNet, containerIfName, err)
	}
	if err := h.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring %s up: %w", containerIfName, err)
	}
	lo, err := h.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("look up lo in the container: %w", err)
	}
	if err := h.LinkSetUp(lo); err != nil {
		return fmt.Errorf("bring lo up: %w", err)
	}
	route := &netlink.Route{LinkIndex: link.Attrs().Index, Gw: gateway, Scope: netlink.SCOPE_UNIVERSE}
	if err := h.RouteAdd(route); err != nil {
		return fmt.Errorf("add the default route via %s: %w", gateway, err)
	}
	return nil
}

// Detach deletes the host side of container id's veth pair (the peer goes
// with it) and releases its IP. Idempotent, and works when the container's
// processes are already gone (after a crash).
func (m *Manager) Detach(id string) error {
	hostName, err := hostVethName(id)
	if err != nil {
		return fmt.Errorf("detach: %w", err)
	}
	var errs []error
	if err := deleteHostVeth(hostName, id); err != nil {
		errs = append(errs, fmt.Errorf("detach container %s: %w", short(id), err))
	}
	if err := m.release(id); err != nil {
		errs = append(errs, fmt.Errorf("detach container %s: %w", short(id), err))
	}
	return errors.Join(errs...)
}

// deleteHostVeth deletes the veth called name if it belongs to container
// id: its alias is id's, or it has none (a crash right after its creation).
// A link of another kind, or the veth of another container sharing the ID
// prefix, is left alone. A missing link is not an error.
func deleteHostVeth(name, id string) error {
	link, err := netlink.LinkByName(name)
	if isLinkNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up %s: %w", name, err)
	}
	if !ownVeth(link, id, true) {
		return nil
	}
	if err := netlink.LinkDel(link); err != nil && !errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

// removeStaleVeth deletes a veth left by an earlier Attach of container id;
// any other link called name is an error (ID prefix collision).
func removeStaleVeth(name, id string) error {
	link, err := netlink.LinkByName(name)
	if isLinkNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up %s: %w", name, err)
	}
	if !ownVeth(link, id, false) {
		return fmt.Errorf("network interface %s already exists (alias %q)", name, link.Attrs().Alias)
	}
	if err := netlink.LinkDel(link); err != nil && !errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("delete stale %s: %w", name, err)
	}
	return nil
}

// ownVeth reports whether link is a veth of container id, judging by its
// alias; allowNoAlias accepts a veth without alias unless it is a port of
// another bridge (Docker names its veths "veth" + 7 random hex digits).
func ownVeth(link netlink.Link, id string, allowNoAlias bool) bool {
	if link.Type() != "veth" {
		return false
	}
	switch alias := link.Attrs().Alias; {
	case alias == vethAlias(id):
		return true
	case alias != "" || !allowNoAlias:
		return false
	}
	mi := link.Attrs().MasterIndex
	if mi == 0 {
		return true
	}
	master, err := netlink.LinkByIndex(mi)
	return err == nil && master.Attrs().Name == paths.BridgeName
}

// isLinkNotFound reports whether err means that the link does not exist.
func isLinkNotFound(err error) bool {
	if err == nil {
		return false
	}
	var nf netlink.LinkNotFoundError
	return errors.As(err, &nf) || errors.Is(err, unix.ENODEV)
}
