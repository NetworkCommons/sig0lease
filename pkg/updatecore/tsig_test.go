package updatecore

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/NetworkCommons/sig0lease/logging"
)

func testTSIGSecretB64() string {
	return base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func mustTSIGKey(t *testing.T, name, alg string) *TSIGKey {
	t.Helper()
	k, err := NewTSIGKey(name, alg, testTSIGSecretB64(), 300)
	if err != nil {
		t.Fatalf("NewTSIGKey(%q, %q): %v", name, alg, err)
	}
	return k
}

// signServerTSIGReply mimics an RFC 8945 authoritative server verifying a client's TSIG
// request and signing its response bound to the request's MAC.
func signServerTSIGReply(t *testing.T, serverKey *TSIGKey, query, resp *dns.Msg, tsigErr uint16) *dns.Msg {
	t.Helper()
	// dns.Server hands handlers a message unpacked only through the Question section;
	// unpack the full wire buffer when called from startTestAuthoritative's goroutine.
	if len(query.Data) > 0 && len(query.Pseudo) == 0 {
		if err := query.Unpack(); err != nil {
			t.Errorf("server Unpack incoming query: %v", err)
			return replyTo(query, dns.RcodeFormatError)
		}
	}
	reqMAC, ok := RequestTSIGMAC(query)
	if !ok {
		t.Errorf("incoming query has no TSIG RR")
		return replyTo(query, dns.RcodeFormatError)
	}
	cp := query.Copy()
	cp.Data = bytes.Clone(query.Data)
	cp.Pseudo = slices.Clone(query.Pseudo)
	opt := dns.TSIGOption{}
	if err := dns.TSIGVerify(cp, dns.HmacTSIG{Secret: serverKey.Secret}, &opt); err != nil {
		// Return NOTAUTH + BADSIG unsigned per RFC 8945 S5.3.2.
		resp.Rcode = dns.RcodeNotAuth
		ts := dns.NewTSIG(serverKey.Name, serverKey.Algorithm, serverKey.Fudge, time.Now().Unix())
		ts.Error = dns.RcodeBadSig
		ts.OrigID = query.ID
		resp.Pseudo = append(resp.Pseudo, ts)
		return resp
	}

	now := time.Now().Unix()
	ts := dns.NewTSIG(serverKey.Name, serverKey.Algorithm, serverKey.Fudge, now)
	ts.TimeSigned = uint64(now)
	ts.Fudge = serverKey.Fudge
	ts.Error = tsigErr
	ts.OrigID = query.ID
	resp.Data = nil
	resp.Pseudo = append(resp.Pseudo, ts)

	if tsigErr == dns.RcodeBadKey || tsigErr == dns.RcodeBadSig {
		return resp
	}
	replyOpt := dns.TSIGOption{RequestMAC: reqMAC}
	if err := dns.TSIGSign(resp, dns.HmacTSIG{Secret: serverKey.Secret}, &replyOpt); err != nil {
		t.Errorf("server TSIGSign failed: %v", err)
		return replyTo(query, dns.RcodeServerFailure)
	}
	return resp
}

func TestNewTSIGKey_ValidationAndAlgorithms(t *testing.T) {
	validSecret := testTSIGSecretB64()
	for _, alg := range []string{"", "hmac-sha256", "HMAC-SHA256.", "hmac-sha384", "hmac-sha512", "hmac-sha224", "hmac-sha1."} {
		k, err := NewTSIGKey("Proxy-Key.Example.ORG", alg, validSecret, 0)
		if err != nil {
			t.Fatalf("NewTSIGKey(alg=%q) unexpected error: %v", alg, err)
		}
		if k.Name != "proxy-key.example.org." {
			t.Fatalf("canonical Name = %q, want proxy-key.example.org.", k.Name)
		}
		if k.Fudge != DefaultTSIGFudge {
			t.Fatalf("default Fudge = %d, want %d", k.Fudge, DefaultTSIGFudge)
		}
	}

	bad := []struct {
		name, keyName, alg, secret string
		want                       string
	}{
		{"empty key name", "", "hmac-sha256", validSecret, "key name is required"},
		{"root key name", ".", "hmac-sha256", validSecret, "key name is required"},
		{"empty label", "a..example.", "hmac-sha256", validSecret, "empty"},
		{"deprecated md5", "k.example.", "hmac-md5", validSecret, "deprecated"},
		{"deprecated md5 fqdn", "k.example.", "hmac-md5.sig-alg.reg.int.", validSecret, "deprecated"},
		{"unknown alg", "k.example.", "hmac-blake2b", validSecret, "unsupported tsig algorithm"},
		{"empty secret", "k.example.", "hmac-sha256", "   ", "secret cannot be empty"},
		{"invalid base64", "k.example.", "hmac-sha256", "not-valid-base64!!!", "not valid base64"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewTSIGKey(tc.keyName, tc.alg, tc.secret, 300); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewTSIGKey error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestBuildAndSignTSIG_RoundTripAndMinimalReplies(t *testing.T) {
	key := mustTSIGKey(t, "tsig-key.dev.zenr.io", "hmac-sha256")
	prereq := &dns.ANY{Hdr: dns.Header{Name: "host.dev.zenr.io.", Class: dns.ClassNONE}}
	add := mustRR(t, "host.dev.zenr.io. 300 IN A 192.0.2.10")

	req, err := BuildAndSignTSIG("dev.zenr.io.", []dns.RR{prereq}, []dns.RR{add}, key)
	if err != nil {
		t.Fatalf("BuildAndSignTSIG: %v", err)
	}
	reqMAC, ok := RequestTSIGMAC(req)
	if !ok || reqMAC == "" {
		t.Fatalf("expected non-empty request TSIG MAC")
	}

	// Simulate wire receive on the server side.
	wireReq := &dns.Msg{Data: bytes.Clone(req.Data)}
	if err := wireReq.Unpack(); err != nil {
		t.Fatalf("server Unpack request: %v", err)
	}
	if err := dns.TSIGVerify(wireReq, dns.HmacTSIG{Secret: key.Secret}, &dns.TSIGOption{}); err != nil {
		t.Fatalf("server TSIGVerify request failed: %v", err)
	}

	// Verify both RFC 2136 S3.8 response shapes: echoed Zone section (QDCOUNT=1) and
	// minimal header-only response (QDCOUNT=0), with and without an EDNS0 OPT RR.
	for _, tc := range []struct {
		name     string
		withZone bool
		withOPT  bool
	}{
		{"echoed_zone_no_opt", true, false},
		{"echoed_zone_with_opt", true, true},
		{"minimal_no_zone_no_opt", false, false},
		{"minimal_no_zone_with_opt", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &dns.Msg{MsgHeader: dns.MsgHeader{ID: req.ID, Opcode: dns.OpcodeUpdate, Response: true, Rcode: dns.RcodeSuccess}}
			if tc.withZone {
				resp.Question = req.Question
			}
			if tc.withOPT {
				resp.UDPSize = 1232
			}
			signedResp := signServerTSIGReply(t, key, req, resp, dns.RcodeSuccess)
			if len(signedResp.Data) == 0 {
				if err := signedResp.Pack(); err != nil {
					t.Fatalf("Pack response: %v", err)
				}
			}
			recvResp := &dns.Msg{Data: bytes.Clone(signedResp.Data)}
			if err := recvResp.Unpack(); err != nil {
				t.Fatalf("Unpack response: %v", err)
			}
			if err := key.VerifyResponse(recvResp, reqMAC); err != nil {
				t.Fatalf("VerifyResponse(%s) failed: %v", tc.name, err)
			}
		})
	}
}

func TestTSIG_VerifyResponse_RejectsTamperDowngradeAndErrors(t *testing.T) {
	key := mustTSIGKey(t, "proxy-key.example.", "hmac-sha512")
	req, err := BuildAndSignTSIG("example.", nil, []dns.RR{mustRR(t, "a.example. 60 IN A 192.0.2.1")}, key)
	if err != nil {
		t.Fatalf("BuildAndSignTSIG: %v", err)
	}
	reqMAC, _ := RequestTSIGMAC(req)

	unpackWire := func(m *dns.Msg) *dns.Msg {
		t.Helper()
		if len(m.Data) == 0 {
			if err := m.Pack(); err != nil {
				t.Fatalf("Pack: %v", err)
			}
		}
		u := &dns.Msg{Data: bytes.Clone(m.Data)}
		if err := u.Unpack(); err != nil {
			t.Fatalf("Unpack: %v", err)
		}
		return u
	}

	// 1. Unsigned response must fail closed.
	unsigned := unpackWire(replyTo(req, dns.RcodeSuccess))
	if err := key.VerifyResponse(unsigned, reqMAC); err == nil || !strings.Contains(err.Error(), "no TSIG") {
		t.Fatalf("expected missing-TSIG error, got %v", err)
	}

	// 2. Algorithm downgrade (response signed with same secret under hmac-sha1 instead of hmac-sha512) must fail.
	downgradedKey, err := NewTSIGKey("proxy-key.example.", "hmac-sha1", testTSIGSecretB64(), 300)
	if err != nil {
		t.Fatal(err)
	}
	downgradeResp := replyTo(req, dns.RcodeSuccess)
	downgradeTSIG := dns.NewTSIG(downgradedKey.Name, downgradedKey.Algorithm, 300, time.Now().Unix())
	downgradeTSIG.OrigID = req.ID
	downgradeResp.Pseudo = append(downgradeResp.Pseudo, downgradeTSIG)
	if err := dns.TSIGSign(downgradeResp, dns.HmacTSIG{Secret: downgradedKey.Secret}, &dns.TSIGOption{RequestMAC: reqMAC}); err != nil {
		t.Fatal(err)
	}
	if err := key.VerifyResponse(unpackWire(downgradeResp), reqMAC); err == nil || !strings.Contains(err.Error(), "algorithm") {
		t.Fatalf("expected algorithm-mismatch rejection, got %v", err)
	}

	// 3. Wrong request MAC binding (replay of a valid TSIG from a different request) must fail.
	otherReq, err := BuildAndSignTSIG("example.", nil, []dns.RR{mustRR(t, "b.example. 60 IN A 192.0.2.2")}, key)
	if err != nil {
		t.Fatal(err)
	}
	otherMAC, _ := RequestTSIGMAC(otherReq)
	validResp := unpackWire(signServerTSIGReply(t, key, req, replyTo(req, dns.RcodeSuccess), dns.RcodeSuccess))
	if err := key.VerifyResponse(validResp, otherMAC); err == nil {
		t.Fatal("expected VerifyResponse to reject a response bound to a different request MAC")
	}

	// 4. Server BADKEY and BADTIME errors must surface as *TSIGAuthError.
	for _, code := range []uint16{dns.RcodeBadKey, dns.RcodeBadSig, dns.RcodeBadTime} {
		errResp := replyTo(req, dns.RcodeNotAuth)
		errResp = unpackWire(signServerTSIGReply(t, key, req, errResp, code))
		err := key.VerifyResponse(errResp, reqMAC)
		var authErr *TSIGAuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("TSIG error %d: expected *TSIGAuthError, got %v", code, err)
		}
	}
}

func TestCoordinator_SendUpdate_TSIGEndToEndAndSpoofedUDPFallback(t *testing.T) {
	key := mustTSIGKey(t, "tsig.zenr.io.", "hmac-sha256")
	var udpCount, tcpCount atomic.Int32

	// Simulate an on-path attacker or broken middlebox returning an unsigned NOERROR over UDP,
	// while the real authoritative server over TCP verifies the request TSIG and signs its reply.
	addr := startTestAuthoritative(t, func(tcp bool, query *dns.Msg) *dns.Msg {
		if !tcp {
			udpCount.Add(1)
			return replyTo(query, dns.RcodeSuccess) // unsigned spoofed UDP NOERROR!
		}
		tcpCount.Add(1)
		return signServerTSIGReply(t, key, query, replyTo(query, dns.RcodeSuccess), dns.RcodeSuccess)
	})

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	logger := logging.NewLogger("info")
	os.Stdout = stdout

	c := NewCoordinator(logger, nil, &StaticUpstream{Zone: "zenr.io.", Addr: addr})
	c.SetTSIG(key)

	updateMsg, err := BuildAndSignTSIG("zenr.io.", nil, []dns.RR{mustRR(t, "host.zenr.io. 60 IN A 192.0.2.55")}, key)
	if err != nil {
		t.Fatalf("BuildAndSignTSIG: %v", err)
	}

	resp, err := c.SendUpdate(context.Background(), "zenr.io.", updateMsg)
	w.Close()
	out, _ := io.ReadAll(r)

	if err != nil {
		t.Fatalf("SendUpdate failed after spoofed UDP -> verified TCP fallback: %v", err)
	}
	if resp == nil || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if udpCount.Load() != 1 || tcpCount.Load() != 1 {
		t.Fatalf("expected 1 rejected UDP attempt and 1 verified TCP attempt, got udp=%d tcp=%d", udpCount.Load(), tcpCount.Load())
	}
	if !strings.Contains(string(out), "DNS update applied: zone=zenr.io.") {
		t.Fatalf("expected applied update INFO log, got:\n%s", out)
	}
}

func TestCoordinator_SendUpdate_SpoofedUDPBadKeyAndBadSigFallBackToVerifiedTCP(t *testing.T) {
	key := mustTSIGKey(t, "tsig.zenr.io.", "hmac-sha256")
	for _, spoofCode := range []uint16{dns.RcodeBadKey, dns.RcodeBadSig} {
		t.Run(tsigErrorString(spoofCode), func(t *testing.T) {
			var udpCount, tcpCount atomic.Int32
			addr := startTestAuthoritative(t, func(tcp bool, query *dns.Msg) *dns.Msg {
				if !tcp {
					udpCount.Add(1)
					resp := replyTo(query, dns.RcodeNotAuth)
					ts := dns.NewTSIG(key.Name, key.Algorithm, 300, time.Now().Unix())
					ts.Error = spoofCode
					ts.OrigID = query.ID
					resp.Pseudo = append(resp.Pseudo, ts)
					return resp
				}
				tcpCount.Add(1)
				return signServerTSIGReply(t, key, query, replyTo(query, dns.RcodeSuccess), dns.RcodeSuccess)
			})

			c := NewCoordinator(testLogger(), nil, &StaticUpstream{Zone: "zenr.io.", Addr: addr})
			c.SetTSIG(key)

			updateMsg, err := BuildAndSignTSIG("zenr.io.", nil, []dns.RR{mustRR(t, "host.zenr.io. 60 IN A 192.0.2.55")}, key)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.SendUpdate(context.Background(), "zenr.io.", updateMsg)
			if err != nil {
				t.Fatalf("SendUpdate aborted on spoofed UDP %s instead of recovering over TCP: %v", tsigErrorString(spoofCode), err)
			}
			if resp == nil || resp.Rcode != dns.RcodeSuccess {
				t.Fatalf("unexpected TCP response: %+v", resp)
			}
			if udpCount.Load() != 1 || tcpCount.Load() != 1 {
				t.Fatalf("expected udp=1 tcp=1, got udp=%d tcp=%d", udpCount.Load(), tcpCount.Load())
			}
		})
	}
}

func TestCoordinator_SendUpdate_GenuineBadKeyConfirmedOverTCPAndAuthenticatedBadTimeFailsFast(t *testing.T) {
	proxyKey := mustTSIGKey(t, "tsig.zenr.io.", "hmac-sha256")

	// 1. Genuine unsigned BADKEY on both UDP and TCP confirms over TCP and surfaces *TSIGAuthError.
	var badKeyCalls atomic.Int32
	badKeyAddr := startTestAuthoritative(t, func(_ bool, query *dns.Msg) *dns.Msg {
		badKeyCalls.Add(1)
		resp := replyTo(query, dns.RcodeNotAuth)
		ts := dns.NewTSIG(proxyKey.Name, proxyKey.Algorithm, 300, time.Now().Unix())
		ts.Error = dns.RcodeBadKey
		ts.OrigID = query.ID
		resp.Pseudo = append(resp.Pseudo, ts)
		return resp
	})
	c1 := NewCoordinator(testLogger(), nil, &StaticUpstream{Zone: "zenr.io.", Addr: badKeyAddr})
	c1.SetTSIG(proxyKey)
	msg1, err := BuildAndSignTSIG("zenr.io.", nil, []dns.RR{mustRR(t, "host.zenr.io. 60 IN A 192.0.2.55")}, proxyKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c1.SendUpdate(context.Background(), "zenr.io.", msg1)
	var authErr *TSIGAuthError
	if err == nil || !errors.As(err, &authErr) || !strings.Contains(err.Error(), "BADKEY") {
		t.Fatalf("expected *TSIGAuthError with BADKEY, got %v", err)
	}
	if badKeyCalls.Load() != 2 {
		t.Fatalf("expected UDP + TCP confirmation (2 calls) for unsigned BADKEY, got %d", badKeyCalls.Load())
	}

	// 2. Authenticated BADTIME (valid HMAC bound to reqMAC) fails fast on UDP in 1 call.
	var badTimeCalls atomic.Int32
	badTimeAddr := startTestAuthoritative(t, func(_ bool, query *dns.Msg) *dns.Msg {
		badTimeCalls.Add(1)
		return signServerTSIGReply(t, proxyKey, query, replyTo(query, dns.RcodeNotAuth), dns.RcodeBadTime)
	})
	c2 := NewCoordinator(testLogger(), nil, &StaticUpstream{Zone: "zenr.io.", Addr: badTimeAddr})
	c2.SetTSIG(proxyKey)
	msg2, err := BuildAndSignTSIG("zenr.io.", nil, []dns.RR{mustRR(t, "host.zenr.io. 60 IN A 192.0.2.56")}, proxyKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c2.SendUpdate(context.Background(), "zenr.io.", msg2)
	if err == nil || !errors.As(err, &authErr) || !authErr.Authenticated || !strings.Contains(err.Error(), "BADTIME") {
		t.Fatalf("expected authenticated *TSIGAuthError with BADTIME, got %v", err)
	}
	if badTimeCalls.Load() != 1 {
		t.Fatalf("expected authenticated BADTIME to fail fast in 1 UDP call without TCP retry, got %d", badTimeCalls.Load())
	}
}
