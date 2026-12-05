package network

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// withHostFiles points WriteEtcFiles at sample host files (an empty content
// means the file does not exist) for the duration of the test.
func withHostFiles(t *testing.T, hosts, resolv string) {
	t.Helper()
	dir := t.TempDir()
	oldHosts, oldResolv := hostHostsPath, hostResolvConfPath
	hostHostsPath = filepath.Join(dir, "hosts")
	hostResolvConfPath = filepath.Join(dir, "resolv.conf")
	t.Cleanup(func() { hostHostsPath, hostResolvConfPath = oldHosts, oldResolv })
	for path, content := range map[string]string{hostHostsPath: hosts, hostResolvConfPath: resolv} {
		if content == "" {
			continue
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// writeEtc runs WriteEtcFiles into a new directory and returns the files.
func writeEtc(t *testing.T, f EtcFiles) (hostname, hosts, resolv string) {
	t.Helper()
	dir := t.TempDir()
	if err := WriteEtcFiles(dir, f); err != nil {
		t.Fatalf("WriteEtcFiles(%+v): %v", f, err)
	}
	read := func(name string) string {
		p := filepath.Join(dir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(p); err != nil {
			t.Fatal(err)
		} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode %v, want 0644", name, fi.Mode().Perm())
		}
		return string(data)
	}
	hostname, hosts, resolv = read("hostname"), read("hosts"), read("resolv.conf")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		var names []string
		for _, de := range entries {
			names = append(names, de.Name())
		}
		t.Errorf("files written: %q, want only hostname, hosts and resolv.conf", names)
	}
	return hostname, hosts, resolv
}

const (
	sampleHosts = "127.0.0.1 localhost\n127.0.1.1 devbox\n# comment\n192.168.1.10 nas\n"
	// systemd-resolved's stub resolver with search and options.
	sampleResolvStub = "# This is /run/systemd/resolve/stub-resolv.conf\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch corp.example lan\n"
	// A mix of usable and unusable nameservers.
	sampleResolvMixed = "nameserver 10.255.255.254\n" +
		"nameserver 127.0.0.1\n" +
		"nameserver ::1\n" +
		"nameserver 2001:4860:4860::8888\n" +
		"nameserver fe80::1%eth0\n" +
		"nameserver 0.0.0.0\n" +
		"nameserver ::ffff:127.0.0.1\n" +
		"nameserver not-an-ip\n" +
		"nameserver\n" +
		"; another comment\n" +
		"domain\tcorp.example\n" +
		"sortlist 130.155.160.0/255.255.240.0\n" +
		"  nameserver   192.168.1.1   \n" +
		"options ndots:2\n"
)

func TestWriteEtcFilesBridge(t *testing.T) {
	withHostFiles(t, sampleHosts, sampleResolvMixed)
	hostname, hosts, resolv := writeEtc(t, EtcFiles{Hostname: "web-1", NetworkMode: types.NetworkBridge, IP: "10.88.0.5"})
	if hostname != "web-1\n" {
		t.Errorf("hostname = %q", hostname)
	}
	wantHosts := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n10.88.0.5\tweb-1\n"
	if hosts != wantHosts {
		t.Errorf("hosts = %q, want %q", hosts, wantHosts)
	}
	wantResolv := "nameserver 10.255.255.254\ndomain corp.example\nnameserver 192.168.1.1\noptions ndots:2\n"
	if resolv != wantResolv {
		t.Errorf("resolv.conf = %q, want %q", resolv, wantResolv)
	}
}

func TestWriteEtcFilesLoopbackResolverFallback(t *testing.T) {
	withHostFiles(t, sampleHosts, sampleResolvStub)
	_, _, resolv := writeEtc(t, EtcFiles{Hostname: "box", NetworkMode: types.NetworkBridge, IP: "10.88.0.2"})
	want := "nameserver 8.8.8.8\nnameserver 1.1.1.1\noptions edns0 trust-ad\nsearch corp.example lan\n"
	if resolv != want {
		t.Errorf("resolv.conf = %q, want %q", resolv, want)
	}
}

func TestWriteEtcFilesMissingHostResolvConf(t *testing.T) {
	withHostFiles(t, "", "")
	_, _, resolv := writeEtc(t, EtcFiles{Hostname: "box", NetworkMode: types.NetworkBridge, IP: "10.88.0.2"})
	if want := "nameserver 8.8.8.8\nnameserver 1.1.1.1\n"; resolv != want {
		t.Errorf("resolv.conf = %q, want %q", resolv, want)
	}
}

func TestWriteEtcFilesNone(t *testing.T) {
	withHostFiles(t, sampleHosts, sampleResolvStub)
	hostname, hosts, resolv := writeEtc(t, EtcFiles{Hostname: "isolated", NetworkMode: types.NetworkNone})
	if hostname != "isolated\n" {
		t.Errorf("hostname = %q", hostname)
	}
	if want := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"; hosts != want {
		t.Errorf("hosts = %q, want only the loopback entries %q", hosts, want)
	}
	if !strings.HasPrefix(resolv, "nameserver 8.8.8.8\n") || strings.Contains(resolv, "127.0.0.53") {
		t.Errorf("resolv.conf = %q, want the filtered host file", resolv)
	}
}

func TestWriteEtcFilesHost(t *testing.T) {
	withHostFiles(t, sampleHosts, sampleResolvStub)
	hostname, hosts, resolv := writeEtc(t, EtcFiles{Hostname: "devbox", NetworkMode: types.NetworkHost})
	if hostname != "devbox\n" {
		t.Errorf("hostname = %q", hostname)
	}
	if hosts != sampleHosts {
		t.Errorf("hosts = %q, want the host's %q", hosts, sampleHosts)
	}
	if resolv != sampleResolvStub {
		t.Errorf("resolv.conf = %q, want the host's %q", resolv, sampleResolvStub)
	}

	withHostFiles(t, "", "")
	_, hosts, resolv = writeEtc(t, EtcFiles{Hostname: "devbox", NetworkMode: types.NetworkHost})
	if want := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"; hosts != want {
		t.Errorf("hosts without a host file = %q, want %q", hosts, want)
	}
	if want := "nameserver 8.8.8.8\nnameserver 1.1.1.1\n"; resolv != want {
		t.Errorf("resolv.conf without a host file = %q, want %q", resolv, want)
	}
}

func TestWriteEtcFilesReplacesExisting(t *testing.T) {
	withHostFiles(t, sampleHosts, sampleResolvStub)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hosts"), []byte("old content that is longer than the new one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteEtcFiles(dir, EtcFiles{Hostname: "a", NetworkMode: types.NetworkNone}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "hosts"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "old") {
		t.Errorf("hosts not replaced: %q", data)
	}
}

func TestWriteEtcFilesRejectsBadInput(t *testing.T) {
	withHostFiles(t, sampleHosts, sampleResolvStub)
	for _, f := range []EtcFiles{
		{Hostname: "", NetworkMode: types.NetworkNone},
		{Hostname: "two words", NetworkMode: types.NetworkNone},
		{Hostname: "evil\n10.0.0.1\tbank", NetworkMode: types.NetworkNone},
		{Hostname: strings.Repeat("a", 65), NetworkMode: types.NetworkNone},
		{Hostname: "box", NetworkMode: types.NetworkBridge},                // no IP
		{Hostname: "box", NetworkMode: types.NetworkBridge, IP: "fd00::2"}, // not IPv4
		{Hostname: "box", NetworkMode: types.NetworkBridge, IP: "10.88.0"}, // garbage
		{Hostname: "box", NetworkMode: "overlay"},                          // unknown mode
		{Hostname: "box", NetworkMode: ""},                                 // unset mode
	} {
		dir := t.TempDir()
		if err := WriteEtcFiles(dir, f); err == nil {
			t.Errorf("WriteEtcFiles(%+v) succeeded", f)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("WriteEtcFiles(%+v) failed but wrote %d files", f, len(entries))
		}
	}
}

func TestVethNames(t *testing.T) {
	id := "3f9a1c2b7e10d4c5b6a79e8f0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3"
	host, err := hostVethName(id)
	if err != nil || host != "veth3f9a1c2" {
		t.Errorf("hostVethName = %q, %v; want veth3f9a1c2", host, err)
	}
	peer, err := peerTmpName(id)
	if err != nil || peer != "ceth3f9a1c2" {
		t.Errorf("peerTmpName = %q, %v; want ceth3f9a1c2", peer, err)
	}
	for _, name := range []string{host, peer} {
		if len(name) > 15 {
			t.Errorf("%q is longer than IFNAMSIZ-1", name)
		}
	}
	if got := vethAlias(id); got != "gocker:"+id {
		t.Errorf("vethAlias = %q", got)
	}
	for _, bad := range []string{"", "abc", "3f9a1c", "3f9a/c2b7e", "3f9a 1c2b7e", "../../../x"} {
		if name, err := hostVethName(bad); err == nil {
			t.Errorf("hostVethName(%q) = %q, want an error", bad, name)
		}
		if name, err := peerTmpName(bad); err == nil {
			t.Errorf("peerTmpName(%q) = %q, want an error", bad, name)
		}
	}
}

func TestMACFromIP(t *testing.T) {
	for ip, want := range map[string]string{
		"10.88.0.5":     "02:42:0a:58:00:05",
		"10.88.255.254": "02:42:0a:58:ff:fe",
		"10.88.0.1":     "02:42:0a:58:00:01",
	} {
		mac := macFor(parseIP(t, ip))
		if mac.String() != want {
			t.Errorf("macFor(%s) = %s, want %s", ip, mac, want)
		}
		if mac[0]&0x01 != 0 || mac[0]&0x02 == 0 {
			t.Errorf("macFor(%s) = %s: want a unicast, locally administered address", ip, mac)
		}
	}
	if mac := macFor(parseIP(t, "fd00::1")); mac != nil {
		t.Errorf("macFor(IPv6) = %s, want nil", mac)
	}
}

func TestDefaultNetwork(t *testing.T) {
	subnet, gw := New(t.TempDir()).network()
	if subnet.String() != "10.88.0.0/16" || gw.String() != "10.88.0.1" {
		t.Errorf("network() = %s, %s", subnet, gw)
	}
	if Default().stateDir == "" {
		t.Error("Default() has no state directory")
	}
}

func parseIP(t *testing.T, s string) net.IP {
	t.Helper()
	ip := net.ParseIP(s)
	if ip == nil {
		t.Fatalf("bad test IP %q", s)
	}
	return ip
}
