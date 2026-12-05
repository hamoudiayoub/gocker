package firewall

import (
	"encoding/binary"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func testSubnet(t *testing.T) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(paths.Subnet)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// checkMarshal encodes every expression as netlink would (no socket).
func checkMarshal(t *testing.T, exprs []expr.Any) {
	t.Helper()
	for i, e := range exprs {
		if _, err := expr.Marshal(byte(nftables.TableFamilyIPv4), e); err != nil {
			t.Errorf("expression %d (%T): marshal: %v", i, e, err)
		}
	}
}

func TestDNATExprs(t *testing.T) {
	ip := net.ParseIP("10.88.0.5")
	tests := []struct {
		port  types.PortMapping
		proto byte
		dport []byte
		cport []byte
	}{
		{types.PortMapping{HostPort: 18080, ContainerPort: 8000, Protocol: "tcp"}, unix.IPPROTO_TCP, []byte{0x46, 0xa0}, []byte{0x1f, 0x40}},
		{types.PortMapping{HostPort: 5353, ContainerPort: 53, Protocol: "udp"}, unix.IPPROTO_UDP, []byte{0x14, 0xe9}, []byte{0x00, 0x35}},
	}
	for _, tt := range tests {
		got := dnatExprs(localDest{}, tt.port, ip)
		want := []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{tt.proto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: tt.dport},
			&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.NativeEndian.AppendUint32(nil, unix.RTN_LOCAL)},
			&expr.Immediate{Register: 1, Data: []byte{10, 88, 0, 5}},
			&expr.Immediate{Register: 2, Data: tt.cport},
			&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegProtoMin: 2, Specified: true},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("dnatExprs(%+v):\n got %s\nwant %s", tt.port, dump(got), dump(want))
		}
		checkMarshal(t, got)
	}
}

func TestDNATExprsFallbackAddress(t *testing.T) {
	p := types.PortMapping{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}
	got := dnatExprs(localDest{addr: net.ParseIP("192.168.1.20")}, p, net.ParseIP("10.88.0.7"))
	if len(got) != 9 {
		t.Fatalf("want 9 expressions, got %s", dump(got))
	}
	wantDest := []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{192, 168, 1, 20}},
	}
	if !reflect.DeepEqual(got[4:6], wantDest) {
		t.Errorf("destination match: got %s, want %s", dump(got[4:6]), dump(wantDest))
	}
	for _, e := range got {
		if _, ok := e.(*expr.Fib); ok {
			t.Errorf("fallback rule uses fib: %s", dump(got))
		}
	}
	checkMarshal(t, got)
}

func TestBaseRules(t *testing.T) {
	subnet := testSubnet(t)
	gocker0 := []byte("gocker0\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	saddr := func(ip, mask []byte) []expr.Any {
		return []expr.Any{
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mask, Xor: []byte{0, 0, 0, 0}},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ip},
		}
	}
	daddr := func(ip, mask []byte) []expr.Any {
		e := saddr(ip, mask)
		e[0].(*expr.Payload).Offset = 16
		return e
	}
	ctStatus := func(op expr.CmpOp) []expr.Any {
		return []expr.Any{
			&expr.Ct{Register: 1, Key: expr.CtKeySTATUS},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binary.NativeEndian.AppendUint32(nil, 0x20), Xor: []byte{0, 0, 0, 0}},
			&expr.Cmp{Op: op, Register: 1, Data: []byte{0, 0, 0, 0}},
		}
	}
	sub, sub16 := []byte{10, 88, 0, 0}, []byte{255, 255, 0, 0}
	lo, lo8 := []byte{127, 0, 0, 0}, []byte{255, 0, 0, 0}
	want := []ruleSpec{
		{chainPostrouting, concat(saddr(sub, sub16), []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: gocker0},
			&expr.Masq{},
		})},
		{chainPostrouting, concat(saddr(lo, lo8), []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: gocker0},
			&expr.Masq{},
		})},
		{chainPostrouting, concat(saddr(sub, sub16), daddr(sub, sub16), ctStatus(expr.CmpOpNeq), []expr.Any{&expr.Masq{}})},
		{chainInput, concat([]expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: gocker0},
		}, daddr(lo, lo8), ctStatus(expr.CmpOpEq), []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}})},
	}

	got := baseRules(subnet, "gocker0", true)
	if len(got) != len(want) {
		t.Fatalf("withCT: %d rules, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].chain != want[i].chain || !reflect.DeepEqual(got[i].exprs, want[i].exprs) {
			t.Errorf("rule %d:\n got %s %s\nwant %s %s", i, got[i].chain, dump(got[i].exprs), want[i].chain, dump(want[i].exprs))
		}
		checkMarshal(t, got[i].exprs)
	}

	noCT := baseRules(subnet, "gocker0", false)
	if len(noCT) != 2 {
		t.Fatalf("without ct: %d rules, want the 2 plain masquerade rules", len(noCT))
	}
	for i, r := range noCT {
		if !reflect.DeepEqual(r, want[i]) {
			t.Errorf("without ct, rule %d differs: %s", i, dump(r.exprs))
		}
		for _, e := range r.exprs {
			if _, ok := e.(*expr.Ct); ok {
				t.Errorf("without ct, rule %d uses ct", i)
			}
		}
	}
}

func TestChainSpecs(t *testing.T) {
	want := map[string]struct {
		typ  nftables.ChainType
		hook nftables.ChainHook
		prio nftables.ChainPriority
	}{
		chainPrerouting:  {nftables.ChainTypeNAT, unix.NF_INET_PRE_ROUTING, -100},
		chainOutput:      {nftables.ChainTypeNAT, unix.NF_INET_LOCAL_OUT, -100},
		chainPostrouting: {nftables.ChainTypeNAT, unix.NF_INET_POST_ROUTING, 100},
		chainInput:       {nftables.ChainTypeFilter, unix.NF_INET_LOCAL_IN, 0},
	}
	if len(chainSpecs) != len(want) {
		t.Fatalf("%d chains, want %d", len(chainSpecs), len(want))
	}
	for _, s := range chainSpecs {
		w, ok := want[s.name]
		if !ok || s.typ != w.typ || *s.hook != w.hook || *s.prio != w.prio {
			t.Errorf("chain %s: type %s hook %d priority %d; want %+v", s.name, s.typ, *s.hook, *s.prio, w)
		}
	}
	// Every rule goes to a declared chain.
	for _, r := range baseRules(testSubnet(t), paths.BridgeName, true) {
		if _, ok := want[r.chain]; !ok {
			t.Errorf("base rule in undeclared chain %q", r.chain)
		}
	}
}

// fakeRuleset is a table as load would return it, without netlink.
func fakeRuleset(tags ...string) *ruleset {
	table := &nftables.Table{Name: "gocker", Family: nftables.TableFamilyIPv4}
	rs := &ruleset{chains: map[string]*nftables.Chain{}}
	for _, name := range []string{chainPrerouting, chainOutput, chainPostrouting} {
		rs.chains[name] = &nftables.Chain{Name: name, Table: table}
	}
	for i, tag := range tags {
		chain := rs.chains[chainPrerouting]
		if i%2 == 1 {
			chain = rs.chains[chainOutput]
		}
		ud := encodeUserData(tag)
		if tag == "" {
			ud = nil
		}
		rs.rules = append(rs.rules, &nftables.Rule{Table: table, Chain: chain, Handle: uint64(i + 1), UserData: ud})
	}
	return rs
}

func TestRulesetConflictsAndOwnership(t *testing.T) {
	a, b := "aaaaaaaaaaaa", "bbbbbbbbbbbb"
	rs := fakeRuleset(
		baseTag,
		portTag{ID: a, Protocol: "tcp", HostPort: 8080}.String(),
		portTag{ID: a, Protocol: "tcp", HostPort: 8080}.String(),
		portTag{ID: b, Protocol: "udp", HostPort: 53}.String(),
		portTag{ID: b, Protocol: "udp", HostPort: 53}.String(),
		"",
	)
	// A raw (non-TLV) tag written by hand is understood too.
	rs.rules = append(rs.rules, &nftables.Rule{Table: rs.chains[chainOutput].Table, Chain: rs.chains[chainOutput],
		Handle: 99, UserData: []byte(portTag{ID: b, Protocol: "tcp", HostPort: 9000}.String())})

	if p, taken := findConflict(b, []types.PortMapping{{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}}, rs.tags()); !taken || p.HostPort != 8080 {
		t.Errorf("b publishing tcp 8080 owned by a: want a conflict, got %+v %v", p, taken)
	}
	if _, taken := findConflict(a, []types.PortMapping{{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}}, rs.tags()); taken {
		t.Error("a re-publishing its own port: want no conflict")
	}
	if _, taken := findConflict(a, []types.PortMapping{{HostPort: 9000, ContainerPort: 80, Protocol: "tcp"}}, rs.tags()); !taken {
		t.Error("a publishing tcp 9000 owned by b (raw tag): want a conflict")
	}
	if _, taken := findConflict("cccccccccccc", []types.PortMapping{{HostPort: 8080, ContainerPort: 80, Protocol: "udp"}}, rs.tags()); taken {
		t.Error("udp 8080 is free: want no conflict")
	}

	handles := func(rules []*nftables.Rule) []uint64 {
		var out []uint64
		for _, r := range rules {
			out = append(out, r.Handle)
		}
		return out
	}
	if got := handles(rs.rulesOf(a)); !reflect.DeepEqual(got, []uint64{2, 3}) {
		t.Errorf("rulesOf(a) handles = %v, want [2 3]", got)
	}
	if got := handles(rs.rulesOf(b)); !reflect.DeepEqual(got, []uint64{4, 5, 99}) {
		t.Errorf("rulesOf(b) handles = %v, want [4 5 99]", got)
	}
	if got := rs.rulesOf("base"); len(got) != 0 {
		t.Errorf("rulesOf(base) = %v, want none (the base rules belong to no container)", handles(got))
	}
	if got := rs.rulesOf("dddddddddddd"); len(got) != 0 {
		t.Errorf("rulesOf(unknown) = %v, want none", handles(got))
	}
}

func dump(exprs []expr.Any) string {
	var b strings.Builder
	for _, e := range exprs {
		fmt.Fprintf(&b, "\n\t%T%+v", e, e)
	}
	return b.String()
}
