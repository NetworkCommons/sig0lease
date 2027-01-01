package updatecore

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/NetworkCommons/sig0lease/pkg/dnsname"
)

// DefaultTSIGFudge is RFC 8945's standard 300-second clock-skew allowance when a TSIG
// configuration leaves fudge_sec unset.
const DefaultTSIGFudge uint16 = 300

// TSIGAuthError marks an explicit TSIG authentication rejection (e.g. BADKEY, BADSIG,
// BADTIME, BADTRUNC, or algorithm/key mismatch) on an upstream authoritative response.
type TSIGAuthError struct {
	Reason string
	Cause  error
	// Authenticated is true only when the response carried a valid RFC 8945 TSIG MAC
	// verified with the shared secret and bound to the outgoing RequestMAC (for example,
	// an authenticated BADTIME reply per RFC 8945 S5.3.3 / CVE-2017-3142). Unsigned or
	// unverified replies (RFC 8945 S5.3.2 BADKEY/BADSIG, or mismatched key/algorithm/MAC)
	// leave Authenticated false so UDP callers still retry over TCP against blind spoofing.
	Authenticated bool
}

func (e *TSIGAuthError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Reason, e.Cause)
	}
	return e.Reason
}

func (e *TSIGAuthError) Unwrap() error { return e.Cause }

// TSIGKey holds the proxy's RFC 8945 shared-secret TSIG credentials for authenticating
// dynamic DNS UPDATEs to an upstream authoritative server that does not use SIG(0).
// Client-to-proxy requests remain strictly SIG(0)-authenticated (RFC 9664 / RFC 9665).
type TSIGKey struct {
	// Name is the canonical lowercase FQDN of the TSIG key (e.g. "sig0lease-update.").
	Name string
	// Algorithm is the canonical wire FQDN of the HMAC algorithm (e.g. dns.HmacSHA256).
	Algorithm string
	// Secret is the raw decoded shared key material.
	Secret []byte
	// Fudge is the permitted clock skew in seconds (DefaultTSIGFudge when 0 is passed to NewTSIGKey).
	Fudge uint16

	now func() time.Time
}

// ParseTSIGAlgorithm normalizes an RFC 8945 / BIND TSIG algorithm name (case-insensitive,
// trailing dot optional) to its canonical DNS wire constant. Empty defaults to HMAC-SHA256.
// Legacy HMAC-MD5 is explicitly refused.
func ParseTSIGAlgorithm(alg string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(alg))
	if s == "" {
		return dns.HmacSHA256, nil
	}
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	switch s {
	case dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512, dns.HmacSHA224, dns.HmacSHA1:
		return s, nil
	case "hmac-md5.", dns.HmacMD5:
		return "", fmt.Errorf("tsig algorithm %q is deprecated and not supported (use hmac-sha256, hmac-sha384 or hmac-sha512)", alg)
	default:
		return "", fmt.Errorf("unsupported tsig algorithm %q (want hmac-sha256, hmac-sha384, hmac-sha512, hmac-sha224 or hmac-sha1)", alg)
	}
}

// NewTSIGKey validates and constructs a TSIGKey from a key name, algorithm name (default
// hmac-sha256), base64-encoded secret, and clock-skew fudge in seconds (0 uses DefaultTSIGFudge).
func NewTSIGKey(name, algorithm, secretBase64 string, fudge uint16) (*TSIGKey, error) {
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" || trimmedName == "." {
		return nil, fmt.Errorf("tsig key name is required")
	}
	fqdn := dnsutil.Fqdn(trimmedName)
	labels := dnsname.Labels(fqdn)
	if len(labels) < 2 {
		return nil, fmt.Errorf("tsig key name %q must have at least one non-root label", name)
	}
	for _, lbl := range labels[:len(labels)-1] {
		if err := dnsname.CheckLabel(lbl); err != nil {
			return nil, fmt.Errorf("tsig key name %q: %w", name, err)
		}
	}
	canonName := dnsname.Fold(fqdn)

	canonAlg, err := ParseTSIGAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}

	b64 := strings.TrimSpace(secretBase64)
	if b64 == "" {
		return nil, fmt.Errorf("tsig secret cannot be empty")
	}
	secret, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("tsig secret is not valid base64: %w", err)
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("tsig secret decoded to 0 bytes")
	}

	if fudge == 0 {
		fudge = DefaultTSIGFudge
	}
	return &TSIGKey{
		Name:      canonName,
		Algorithm: canonAlg,
		Secret:    bytes.Clone(secret),
		Fudge:     fudge,
		now:       time.Now,
	}, nil
}

func (k *TSIGKey) clockNow() time.Time {
	if k != nil && k.now != nil {
		return k.now()
	}
	return time.Now()
}

// SignMessage appends a canonical TSIG record to msg and computes its MAC + wire encoding.
// TimeSigned and Fudge are initialized explicitly before calling dns.TSIGSign because
// codeberg.org/miekg/dns v0.6.82 hashes t.TimeSigned before its zero-check backfill.
func (k *TSIGKey) SignMessage(msg *dns.Msg) (*dns.Msg, error) {
	if msg == nil {
		return nil, fmt.Errorf("updatecore: message cannot be nil")
	}
	if k == nil || len(k.Secret) == 0 || k.Name == "" || k.Algorithm == "" {
		return nil, fmt.Errorf("updatecore: TSIG key is not configured")
	}
	fudge := k.Fudge
	if fudge == 0 {
		fudge = DefaultTSIGFudge
	}
	signedAt := k.clockNow().Unix()
	tsigRR := dns.NewTSIG(k.Name, k.Algorithm, fudge, signedAt)
	tsigRR.Hdr.Name = k.Name
	tsigRR.Hdr.Class = dns.ClassANY
	tsigRR.Hdr.TTL = 0
	tsigRR.Algorithm = k.Algorithm
	tsigRR.TimeSigned = uint64(signedAt)
	tsigRR.Fudge = fudge

	// Clear stale wire bytes so TSIGSign packs the stub TSIG cleanly.
	origPseudoLen := len(msg.Pseudo)
	msg.Data = nil
	msg.Pseudo = append(msg.Pseudo, tsigRR)

	opt := dns.TSIGOption{}
	if err := dns.TSIGSign(msg, dns.HmacTSIG{Secret: k.Secret}, &opt); err != nil {
		msg.Pseudo = msg.Pseudo[:origPseudoLen]
		msg.Data = nil
		return nil, fmt.Errorf("updatecore: failed to TSIG-sign upstream UPDATE: %w", err)
	}
	return msg, nil
}

// BuildAndSignTSIG constructs an RFC 2136 UPDATE message for upstreamZone containing
// prereqs and records (the TSIG counterpart to BuildAndSign) and signs it with tsigKey.
func BuildAndSignTSIG(upstreamZone string, prereqs, records []dns.RR, tsigKey *TSIGKey) (*dns.Msg, error) {
	if tsigKey == nil || len(tsigKey.Secret) == 0 {
		return nil, fmt.Errorf("updatecore: TSIG signing key is not configured")
	}
	msg, err := buildUpdateMsg(upstreamZone, prereqs, records)
	if err != nil {
		return nil, err
	}
	return tsigKey.SignMessage(msg)
}

// RequestTSIGMAC extracts the hex-encoded MAC from the trailing TSIG RR of a signed request,
// or returns empty string if msg carries no TSIG RR.
func RequestTSIGMAC(msg *dns.Msg) (string, bool) {
	if msg == nil || len(msg.Pseudo) == 0 {
		return "", false
	}
	t, ok := msg.Pseudo[len(msg.Pseudo)-1].(*dns.TSIG)
	if !ok || t == nil {
		return "", false
	}
	return t.MAC, true
}

func tsigErrorString(code uint16) string {
	switch code {
	case dns.RcodeSuccess:
		return "NOERROR"
	case dns.RcodeBadSig:
		return "BADSIG"
	case dns.RcodeBadKey:
		return "BADKEY"
	case dns.RcodeBadTime:
		return "BADTIME"
	case dns.RcodeBadTrunc:
		return "BADTRUNC"
	default:
		if s, ok := dns.RcodeToString[code]; ok {
			return s
		}
		return fmt.Sprintf("CODE_%d", code)
	}
}

// VerifyResponse validates the RFC 8945 TSIG record on an authoritative server's response,
// binding verification to requestMAC and enforcing strict key-name and algorithm matching
// so an attacker cannot downgrade the HMAC algorithm in the response.
func (k *TSIGKey) VerifyResponse(resp *dns.Msg, requestMAC string) error {
	if k == nil || len(k.Secret) == 0 {
		return fmt.Errorf("TSIG key is not configured")
	}
	if resp == nil {
		return fmt.Errorf("nil response")
	}
	if requestMAC == "" {
		return fmt.Errorf("missing request TSIG MAC for response verification")
	}
	if len(resp.Pseudo) == 0 {
		return fmt.Errorf("response carries no TSIG record (rcode=%s)", dns.RcodeToString[resp.Rcode])
	}
	origTSIG, ok := resp.Pseudo[len(resp.Pseudo)-1].(*dns.TSIG)
	if !ok || origTSIG == nil {
		return fmt.Errorf("response carries no trailing TSIG record (rcode=%s)", dns.RcodeToString[resp.Rcode])
	}

	if !dnsname.EqualFold(origTSIG.Hdr.Name, k.Name) {
		return &TSIGAuthError{
			Reason:        fmt.Sprintf("response TSIG key name %q does not match configured %q", origTSIG.Hdr.Name, k.Name),
			Authenticated: false,
		}
	}
	if !dnsname.EqualFold(origTSIG.Algorithm, k.Algorithm) {
		return &TSIGAuthError{
			Reason:        fmt.Sprintf("response TSIG algorithm %q does not match configured %q", origTSIG.Algorithm, k.Algorithm),
			Authenticated: false,
		}
	}

	// RFC 8945 S5.3.2: BADKEY and BADSIG responses carry an empty MAC (unsigned error).
	if origTSIG.Error == dns.RcodeBadKey || origTSIG.Error == dns.RcodeBadSig {
		return &TSIGAuthError{
			Reason:        fmt.Sprintf("upstream rejected TSIG (%s, rcode=%s)", tsigErrorString(origTSIG.Error), dns.RcodeToString[resp.Rcode]),
			Authenticated: false,
		}
	}

	// Verify on a copy with cloned wire bytes and canonicalized lowercase TSIG owner/algorithm
	// so dns.TSIGVerify neither mutates resp.Data permanently on error nor fails HmacTSIG's
	// case-sensitive switch if a server echoed mixed-case domain labels.
	cp := resp.Copy()
	cp.Data = bytes.Clone(resp.Data)
	cp.Pseudo = make([]dns.RR, len(resp.Pseudo))
	copy(cp.Pseudo, resp.Pseudo)
	tsigCopy := origTSIG.Clone().(*dns.TSIG)
	tsigCopy.Hdr.Name = k.Name
	tsigCopy.Algorithm = k.Algorithm
	cp.Pseudo[len(cp.Pseudo)-1] = tsigCopy

	opt := dns.TSIGOption{RequestMAC: requestMAC}
	verifyErr := dns.TSIGVerify(cp, dns.HmacTSIG{Secret: k.Secret}, &opt)

	if origTSIG.Error != dns.RcodeSuccess {
		// codeberg.org/miekg/dns v0.6.82 verifies the HMAC bound to RequestMAC before checking
		// clock skew (returning dns.ErrTime only after HMAC verification succeeds, per
		// CVE-2017-3142/3143). Any other verifyErr indicates an unverified error MAC.
		if verifyErr != nil && !errors.Is(verifyErr, dns.ErrTime) {
			return &TSIGAuthError{
				Reason:        fmt.Sprintf("upstream rejected TSIG (%s) with unverified error MAC", tsigErrorString(origTSIG.Error)),
				Cause:         verifyErr,
				Authenticated: false,
			}
		}
		return &TSIGAuthError{
			Reason:        fmt.Sprintf("upstream rejected TSIG (%s, rcode=%s)", tsigErrorString(origTSIG.Error), dns.RcodeToString[resp.Rcode]),
			Authenticated: true,
		}
	}
	if verifyErr != nil {
		return fmt.Errorf("response TSIG verification failed: %w", verifyErr)
	}
	return nil
}
