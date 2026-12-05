package network

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// Host files read by WriteEtcFiles; unit tests point them at samples.
var (
	hostHostsPath      = "/etc/hosts"
	hostResolvConfPath = "/etc/resolv.conf"
)

// fallbackNameservers replace the host's when none of them is usable from a
// container.
var fallbackNameservers = []string{"8.8.8.8", "1.1.1.1"}

// loopbackHosts starts every /etc/hosts written for a container (not a copy
// of the host's).
const loopbackHosts = "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"

// Names of the files written by WriteEtcFiles.
const (
	hostnameFile   = "hostname"
	hostsFile      = "hosts"
	resolvConfFile = "resolv.conf"
)

// WriteEtcFiles writes hosts, hostname and resolv.conf into dir (normally
// paths.ContainerDir(id)); internal/rootfs bind-mounts them on the
// container's /etc. resolv.conf copies the host's nameservers, search and
// options, replacing loopback nameservers (127.0.0.0/8, ::1), which do not
// answer from another network namespace, by public resolvers; with host
// networking the host's file is copied as is.
//
// Each file is written atomically with mode 0644. The rules per network mode
// are in the package comment.
func WriteEtcFiles(dir string, f EtcFiles) error {
	if err := checkHostname(f.Hostname); err != nil {
		return err
	}
	var hosts, resolv []byte
	var err error
	switch f.NetworkMode {
	case types.NetworkBridge:
		ip := net.ParseIP(f.IP).To4()
		if ip == nil {
			return fmt.Errorf("write /etc files: bridge mode needs the container's IPv4 address, got %q", f.IP)
		}
		hosts = []byte(loopbackHosts + ip.String() + "\t" + f.Hostname + "\n")
		if resolv, err = containerResolvConf(hostResolvConfPath); err != nil {
			return err
		}
	case types.NetworkNone:
		hosts = []byte(loopbackHosts)
		if resolv, err = containerResolvConf(hostResolvConfPath); err != nil {
			return err
		}
	case types.NetworkHost:
		if hosts, err = readHostFile(hostHostsPath, []byte(loopbackHosts)); err != nil {
			return err
		}
		if resolv, err = readHostFile(hostResolvConfPath, nameserverLines(fallbackNameservers)); err != nil {
			return err
		}
	default:
		return fmt.Errorf("write /etc files: unknown network mode %q", f.NetworkMode)
	}

	for _, file := range []struct {
		name string
		data []byte
	}{
		{hostnameFile, []byte(f.Hostname + "\n")},
		{hostsFile, hosts},
		{resolvConfFile, resolv},
	} {
		if err := writeFileAtomic(filepath.Join(dir, file.name), file.data, 0o644); err != nil {
			return fmt.Errorf("write /etc/%s: %w", file.name, err)
		}
	}
	return nil
}

// checkHostname refuses hostnames that would corrupt the files: at most 64
// characters among [a-zA-Z0-9_.-], like `run --hostname`.
func checkHostname(h string) error {
	if h == "" || len(h) > 64 {
		return fmt.Errorf("write /etc files: invalid hostname %q: want 1 to 64 characters", h)
	}
	for _, c := range h {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '.' || c == '_') {
			return fmt.Errorf("write /etc files: invalid hostname %q: only letters, digits, '-', '.' and '_'", h)
		}
	}
	return nil
}

// readHostFile returns the content of a host file, or def if it does not
// exist.
func readHostFile(path string, def []byte) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return def, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the host's %s: %w", path, err)
	}
	return data, nil
}

// containerResolvConf builds a container's resolv.conf from the host's file
// at path (missing: fallback nameservers only).
func containerResolvConf(path string) ([]byte, error) {
	data, err := readHostFile(path, nil)
	if err != nil {
		return nil, err
	}
	return filterResolvConf(data), nil
}

// filterResolvConf keeps the nameserver lines usable from a container's
// network namespace (IPv4, not loopback nor unspecified) and the search,
// domain and options lines, in their order. Without a usable nameserver,
// the fallback nameservers come first.
func filterResolvConf(data []byte) []byte {
	var nameservers int
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], ";") {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if len(fields) < 2 {
				continue
			}
			addr, err := netip.ParseAddr(fields[1])
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() {
				continue
			}
			out = append(out, "nameserver "+addr.String())
			nameservers++
		case "search", "domain", "options":
			out = append(out, strings.Join(fields, " "))
		}
	}
	// A line longer than bufio's limit ends the scan: what was read is kept.
	if nameservers == 0 {
		return append(nameserverLines(fallbackNameservers), joinLines(out)...)
	}
	return joinLines(out)
}

func nameserverLines(addrs []string) []byte {
	var b []byte
	for _, a := range addrs {
		b = append(b, "nameserver "+a+"\n"...)
	}
	return b
}

func joinLines(lines []string) []byte {
	var b []byte
	for _, l := range lines {
		b = append(b, l+"\n"...)
	}
	return b
}
