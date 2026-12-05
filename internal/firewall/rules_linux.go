package firewall

// Pure rule builders: they return nftables expressions without touching
// netlink, so that the unit tests can check them.

import (
	"encoding/binary"
	"net"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// Chains of the gocker table.
const (
	chainPrerouting  = "prerouting"
	chainOutput      = "output"
	chainPostrouting = "postrouting"
	chainInput       = "input"
)

// Registers (16-byte NFT_REG_1 and NFT_REG_2, as nft uses them).
const (
	reg1 = 1
	reg2 = 2
)

// Offsets of the source and destination addresses in the IPv4 header.
const (
	offSaddr = 12
	offDaddr = 16
)

// ipsDstNAT is IPS_DST_NAT of linux/netfilter/nf_conntrack_common.h: the
// connection's destination was rewritten.
const ipsDstNAT = 1 << 5

// loopbackNet is 127.0.0.0/8.
var loopbackNet = &net.IPNet{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.CIDRMask(8, 32)}

// ruleSpec is a rule to add to a chain of the table.
type ruleSpec struct {
	chain string
	exprs []expr.Any
}

// baseRules returns the rules Setup owns (see the package comment); without
// ct, the hairpin masquerade and the input guard are left out.
func baseRules(subnet *net.IPNet, bridge string, withCT bool) []ruleSpec {
	rules := []ruleSpec{
		// ip saddr <subnet> oifname != <bridge> masquerade
		{chainPostrouting, concat(ipIn(offSaddr, subnet), ifname(expr.MetaKeyOIFNAME, expr.CmpOpNeq, bridge), masquerade())},
		// ip saddr 127.0.0.0/8 oifname <bridge> masquerade
		{chainPostrouting, concat(ipIn(offSaddr, loopbackNet), ifname(expr.MetaKeyOIFNAME, expr.CmpOpEq, bridge), masquerade())},
	}
	if withCT {
		rules = append(rules,
			// ip saddr <subnet> ip daddr <subnet> ct status dnat masquerade
			ruleSpec{chainPostrouting, concat(ipIn(offSaddr, subnet), ipIn(offDaddr, subnet), ctDNAT(expr.CmpOpNeq), masquerade())},
			// iifname <bridge> ip daddr 127.0.0.0/8 ct status & dnat == 0 drop
			ruleSpec{chainInput, concat(ifname(expr.MetaKeyIIFNAME, expr.CmpOpEq, bridge), ipIn(offDaddr, loopbackNet), ctDNAT(expr.CmpOpEq),
				[]expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}})},
		)
	}
	return rules
}

// localDest selects the packets addressed to the host: "fib daddr type
// local" when addr is nil, else "ip daddr <addr>" (fallback without fib).
type localDest struct {
	addr net.IP
}

func (d localDest) exprs() []expr.Any {
	if d.addr == nil {
		return []expr.Any{
			&expr.Fib{Register: reg1, FlagDADDR: true, ResultADDRTYPE: true},
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: binary.NativeEndian.AppendUint32(nil, unix.RTN_LOCAL)},
		}
	}
	return []expr.Any{
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseNetworkHeader, Offset: offDaddr, Len: 4},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: d.addr.To4()},
	}
}

// dnatExprs is "meta l4proto <proto> th dport <hostPort> <dest> dnat to
// <ip>:<containerPort>" for a normalized mapping and an IPv4 ip.
func dnatExprs(dest localDest, p types.PortMapping, ip net.IP) []expr.Any {
	proto := byte(unix.IPPROTO_TCP)
	if p.Protocol == "udp" {
		proto = unix.IPPROTO_UDP
	}
	return concat(
		[]expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: reg1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: []byte{proto}},
			&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: binary.BigEndian.AppendUint16(nil, p.HostPort)},
		},
		dest.exprs(),
		[]expr.Any{
			&expr.Immediate{Register: reg1, Data: ip.To4()},
			&expr.Immediate{Register: reg2, Data: binary.BigEndian.AppendUint16(nil, p.ContainerPort)},
			&expr.NAT{
				Type:        expr.NATTypeDestNAT,
				Family:      unix.NFPROTO_IPV4,
				RegAddrMin:  reg1,
				RegProtoMin: reg2,
				Specified:   true,
			},
		},
	)
}

// ipIn is "ip saddr|daddr <n>" (offset offSaddr or offDaddr).
func ipIn(offset uint32, n *net.IPNet) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: reg1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 4},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 4, Mask: []byte(net.IP(n.Mask).To4()), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: reg1, Data: n.IP.Mask(n.Mask).To4()},
	}
}

// ifname is "iifname|oifname ==|!= <name>" (key MetaKeyIIFNAME or
// MetaKeyOIFNAME).
func ifname(key expr.MetaKey, op expr.CmpOp, name string) []expr.Any {
	data := make([]byte, unix.IFNAMSIZ) // NUL-padded, as the kernel stores names
	copy(data, name)
	return []expr.Any{
		&expr.Meta{Key: key, Register: reg1},
		&expr.Cmp{Op: op, Register: reg1, Data: data},
	}
}

// ctDNAT is "ct status & dnat != 0" (op CmpOpNeq) or "== 0" (CmpOpEq).
// ct status is a host-endian 32-bit word.
func ctDNAT(op expr.CmpOp) []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: reg1, Key: expr.CtKeySTATUS},
		&expr.Bitwise{SourceRegister: reg1, DestRegister: reg1, Len: 4,
			Mask: binary.NativeEndian.AppendUint32(nil, ipsDstNAT), Xor: make([]byte, 4)},
		&expr.Cmp{Op: op, Register: reg1, Data: make([]byte, 4)},
	}
}

func masquerade() []expr.Any { return []expr.Any{&expr.Masq{}} }

func concat(parts ...[]expr.Any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
