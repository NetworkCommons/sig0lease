package updatecore

import (
	"fmt"

	"codeberg.org/miekg/dns"
	"github.com/NetworkCommons/sig0lease/pkg/keyrec"
	"github.com/NetworkCommons/sig0lease/pkg/sig0"
)

// buildUpdateMsg constructs an unsigned RFC 2136 UPDATE message for upstreamZone containing
// prereqs as the Prerequisite section, records as the Update section, and the EDNS0 OPT RR.
func buildUpdateMsg(upstreamZone string, prereqs, records []dns.RR) (*dns.Msg, error) {
	msg := dns.NewMsg(upstreamZone, dns.TypeSOA)
	if msg == nil {
		return nil, fmt.Errorf("updatecore: failed to create upstream UPDATE message")
	}
	msg.Opcode = dns.OpcodeUpdate

	for _, rr := range prereqs {
		if rr == nil || rr.Header() == nil {
			continue
		}
		msg.Answer = append(msg.Answer, rr.Clone())
	}

	for _, rr := range records {
		if rr == nil || rr.Header() == nil {
			continue
		}
		msg.Ns = append(msg.Ns, rr.Clone())
	}

	opt := &dns.OPT{Hdr: dns.Header{Name: "."}}
	opt.SetUDPSize(uint16(dns.DefaultMsgSize))
	msg.Extra = append(msg.Extra, opt)
	return msg, nil
}

// BuildAndSign constructs a new UPDATE message for upstreamZone containing prereqs (in the
// given order) as the Prerequisite section and records (in the given order) as the Update
// section, and signs it with signingKey. prereqs may be nil/empty -- most callers have none.
// Every SIG(0)-authenticated UPDATE both handlers send is built here (handlers'
// upstreamTarget.send); it does no per-record-type branching, the callers assemble the
// records. The registrar's own TTLs are set earlier, against the classified instructions
// (handlers.applyRecordTTL), not here.
func BuildAndSign(upstreamZone string, prereqs, records []dns.RR, signingKey *keyrec.LoadedKey) (*dns.Msg, error) {
	if signingKey == nil || signingKey.PublicKey == nil || signingKey.PrivateKey == nil {
		return nil, fmt.Errorf("updatecore: signing key is not configured")
	}

	msg, err := buildUpdateMsg(upstreamZone, prereqs, records)
	if err != nil {
		return nil, err
	}

	signed, err := sig0.SignMessage(msg, signingKey.PublicKey, signingKey.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("updatecore: failed to sign upstream UPDATE: %w", err)
	}
	return signed, nil
}
