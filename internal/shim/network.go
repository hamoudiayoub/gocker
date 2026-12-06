package shim

import (
	"fmt"

	"github.com/hamoudiayoub/gocker/internal/firewall"
	"github.com/hamoudiayoub/gocker/internal/network"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// networkManager is the part of *network.Manager used by the shim.
type networkManager interface {
	Setup() error
	Attach(id string, pid int) (*types.NetworkAttachment, error)
	Detach(id string) error
}

// firewallManager is the part of *firewall.Manager used by the shim.
type firewallManager interface {
	Setup() error
	Publish(id, containerIP string, ports []types.PortMapping) error
	Unpublish(id string) error
}

// Hooks replaced by unit tests, which must not create links, nftables
// rules or files outside GOCKER_ROOT.
var (
	newNetwork    = func() networkManager { return network.Default() }
	newFirewall   = func() firewallManager { return firewall.Default() }
	writeEtcFiles = network.WriteEtcFiles
)

// connect does, from the host, what the container needs before its program
// may run (step 3 of "How it works" in the README): with the bridge network, it sets up the
// bridge and the nftables table, attaches the blocked child whose host PID
// is pid (veth, eth0, IP, default route) and publishes cfg.Ports to its IP;
// in every mode, it writes the hosts, hostname and resolv.conf files that
// init bind-mounts on the container's /etc. It returns the container's IP
// ("" without the bridge).
//
// On failure, what was done is left for Cleanup (Unpublish, Detach), which
// every failed start runs.
func connect(cfg *types.ContainerConfig, pid int) (string, error) {
	ip := ""
	if cfg.NetworkMode == types.NetworkBridge {
		nm, fw := newNetwork(), newFirewall()
		if err := nm.Setup(); err != nil {
			return "", fmt.Errorf("set up the bridge network: %w", err)
		}
		if err := fw.Setup(); err != nil {
			return "", fmt.Errorf("set up the firewall: %w", err)
		}
		att, err := nm.Attach(cfg.ID, pid)
		if err != nil {
			return "", fmt.Errorf("attach container %s to the bridge network: %w", short(cfg.ID), err)
		}
		if att == nil || att.IP == "" {
			return "", fmt.Errorf("attach container %s to the bridge network: no IP address allocated", short(cfg.ID))
		}
		ip = att.IP
		// Publish fails with firewall.ErrPortAllocated ("port is already
		// allocated") when another container holds a host port.
		if err := fw.Publish(cfg.ID, ip, cfg.Ports); err != nil {
			return "", fmt.Errorf("publish the ports of container %s: %w", short(cfg.ID), err)
		}
	}
	files := network.EtcFiles{Hostname: cfg.Hostname, NetworkMode: cfg.NetworkMode, IP: ip}
	if err := writeEtcFiles(paths.ContainerDir(cfg.ID), files); err != nil {
		return "", fmt.Errorf("write /etc/hosts, /etc/hostname and /etc/resolv.conf of container %s: %w", short(cfg.ID), err)
	}
	return ip, nil
}
