package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/NetworkCommons/sig0lease/logging"
	"github.com/NetworkCommons/sig0lease/pkg/dnsmsg"
	"github.com/NetworkCommons/sig0lease/pkg/keyrec"
	"github.com/NetworkCommons/sig0lease/pkg/sig0"
	"github.com/NetworkCommons/sig0lease/pkg/updatecore"
)

func testHandlerTSIGSecret() string {
	return base64.StdEncoding.EncodeToString([]byte("handler-tsig-shared-secret-32byt"))
}

// TestSetup_TSIGOptionsAndValidation verifies that both update_handler and srp_handler accept
// valid TSIG configurations (inline secret or secret_file, optional algorithm/fudge) without
// keystore_dir, and reject mutually exclusive or malformed TSIG settings at Setup time.
func TestSetup_TSIGOptionsAndValidation(t *testing.T) {
	secret := testHandlerTSIGSecret()
	secretFile := filepath.Join(t.TempDir(), "tsig.secret")
	if err := os.WriteFile(secretFile, []byte("  "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range leaseHandlerCases() {
		t.Run(tc.name+"/inline_secret", func(t *testing.T) {
			_, _, err := tc.setup(t, map[string]any{
				"keystore_dir": "",
				"tsig": map[string]any{
					"name":      "proxy-key." + tc.zone,
					"algorithm": "HMAC-SHA384",
					"secret":    secret,
					"fudge_sec": 120,
				},
			})
			if err != nil {
				t.Fatalf("Setup with inline TSIG failed: %v", err)
			}
		})

		t.Run(tc.name+"/secret_file_default_alg", func(t *testing.T) {
			_, _, err := tc.setup(t, map[string]any{
				"keystore_dir": nil,
				"tsig": map[string]any{
					"name":        "proxy-key." + tc.zone,
					"secret_file": secretFile,
				},
			})
			if err != nil {
				t.Fatalf("Setup with secret_file TSIG failed: %v", err)
			}
		})

		bad := []struct {
			name  string
			extra map[string]any
			want  string
		}{
			{"keystore_and_tsig", map[string]any{
				"tsig": map[string]any{"name": "k." + tc.zone, "secret": secret},
			}, "mutually exclusive"},
			{"tsig_not_a_map", map[string]any{
				"keystore_dir": "",
				"tsig":         "hmac-sha256:k:sec",
			}, `"tsig" must be a map`},
			{"unknown_tsig_field", map[string]any{
				"keystore_dir": "",
				"tsig":         map[string]any{"name": "k." + tc.zone, "secret": secret, "algoritm": "hmac-sha256"},
			}, "unrecognized option"},
			{"missing_name", map[string]any{
				"keystore_dir": "",
				"tsig":         map[string]any{"secret": secret},
			}, `"name" is required`},
			{"secret_and_secret_file", map[string]any{
				"keystore_dir": "",
				"tsig":         map[string]any{"name": "k." + tc.zone, "secret": secret, "secret_file": secretFile},
			}, "mutually exclusive"},
			{"missing_secret", map[string]any{
				"keystore_dir": "",
				"tsig":         map[string]any{"name": "k." + tc.zone},
			}, `either "secret" or "secret_file" is required`},
			{"bad_algorithm", map[string]any{
				"keystore_dir": "",
				"tsig":         map[string]any{"name": "k." + tc.zone, "algorithm": "hmac-md5", "secret": secret},
			}, "deprecated"},
			{"bad_base64", map[string]any{
				"keystore_dir": "",
				"tsig":         map[string]any{"name": "k." + tc.zone, "secret": "%%%not-base64%%%"},
			}, "not valid base64"},
			{"bad_fudge", map[string]any{
				"keystore_dir": "",
				"tsig":         map[string]any{"name": "k." + tc.zone, "secret": secret, "fudge_sec": 0},
			}, "fudge_sec"},
		}
		for _, b := range bad {
			t.Run(tc.name+"/reject_"+b.name, func(t *testing.T) {
				if _, _, err := tc.setup(t, b.extra); err == nil || !strings.Contains(err.Error(), b.want) {
					t.Fatalf("Setup error = %v, want one containing %q", err, b.want)
				}
			})
		}
	}
}

// startTSIGOnlyAuthServer starts a local UDP+TCP authoritative test server that refuses any
// UPDATE not authenticated with tsigKey (rejecting SIG(0)-only updates) and signs its UPDATE
// responses with RFC 8945 TSIG.
func startTSIGOnlyAuthServer(t *testing.T, tsigKey *updatecore.TSIGKey) (addr string, updates func() []*dns.Msg) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}

	var mu sync.Mutex
	var gotUpdates []*dns.Msg

	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if err := r.Unpack(); err != nil {
			return
		}
		resp := &dns.Msg{MsgHeader: r.MsgHeader, Question: r.Question}
		resp.Response = true

		if r.Opcode != dns.OpcodeUpdate {
			// Answer pre-forward KEY/RR lookups with NXDOMAIN (empty free zone).
			resp.Rcode = dns.RcodeNameError
			_, _ = resp.WriteTo(w)
			return
		}

		reqMAC, ok := updatecore.RequestTSIGMAC(r)
		if !ok {
			resp.Rcode = dns.RcodeRefused
			_, _ = resp.WriteTo(w)
			return
		}
		cp := r.Copy()
		cp.Data = bytes.Clone(r.Data)
		cp.Pseudo = slices.Clone(r.Pseudo)
		if err := dns.TSIGVerify(cp, dns.HmacTSIG{Secret: tsigKey.Secret}, &dns.TSIGOption{}); err != nil {
			resp.Rcode = dns.RcodeNotAuth
			_, _ = resp.WriteTo(w)
			return
		}

		mu.Lock()
		gotUpdates = append(gotUpdates, r.Copy())
		mu.Unlock()

		resp.Rcode = dns.RcodeSuccess
		now := time.Now().Unix()
		ts := dns.NewTSIG(tsigKey.Name, tsigKey.Algorithm, tsigKey.Fudge, now)
		ts.TimeSigned = uint64(now)
		ts.Fudge = tsigKey.Fudge
		ts.OrigID = r.ID
		resp.Pseudo = append(resp.Pseudo, ts)
		_ = dns.TSIGSign(resp, dns.HmacTSIG{Secret: tsigKey.Secret}, &dns.TSIGOption{RequestMAC: reqMAC})
		_, _ = resp.WriteTo(w)
	})

	for _, srv := range []*dns.Server{{Listener: ln, Handler: handler}, {PacketConn: pc, Handler: handler}} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func(context.Context) { close(started) }
		go func() { _ = srv.ListenAndServe() }()
		<-started
		t.Cleanup(func() { srv.Shutdown(context.Background()) })
	}

	return ln.Addr().String(), func() []*dns.Msg {
		mu.Lock()
		defer mu.Unlock()
		return append([]*dns.Msg(nil), gotUpdates...)
	}
}

// TestHandlers_ClientSIG0ToUpstreamTSIG_EndToEnd proves the Issue #19 contract across both
// UpdateHandler (RFC 9664) and SRPHandler (RFC 9665): clients still authenticate to the proxy
// exclusively with SIG(0), while the proxy re-signs upstream NSUPDATEs (and lease-expiry
// deletes) with TSIG and verifies the authoritative server's TSIG response.
func TestHandlers_ClientSIG0ToUpstreamTSIG_EndToEnd(t *testing.T) {
	secret := testHandlerTSIGSecret()
	tsigKey, err := updatecore.NewTSIGKey("proxy-tsig.test.", "hmac-sha256", secret, 300)
	if err != nil {
		t.Fatal(err)
	}
	authAddr, receivedUpdates := startTSIGOnlyAuthServer(t, tsigKey)

	t.Run("update_handler", func(t *testing.T) {
		h := NewUpdateHandler()
		h.SetLogger(logging.NewLogger("error"))
		t.Cleanup(h.Shutdown)
		if err := h.Setup(map[string]any{
			"upstream_zone": "update.test.",
			"upstream":      authAddr,
			"tsig": map[string]any{
				"name":      "proxy-tsig.test.",
				"algorithm": "hmac-sha256",
				"secret":    secret,
			},
		}); err != nil {
			t.Fatalf("UpdateHandler.Setup: %v", err)
		}

		clientKey, err := keyrec.GenerateKey("alice.update.test.", dns.ED25519, 0, 256)
		if err != nil {
			t.Fatal(err)
		}
		txt, err := dns.New(`alice.update.test. 60 IN TXT "hello-tsig"`)
		if err != nil {
			t.Fatal(err)
		}
		req, err := dnsmsg.NewLeaseUpdate("update.test.", []*dns.KEY{clientKey.PublicKey}, []dns.RR{txt}, 60, 120)
		if err != nil {
			t.Fatal(err)
		}
		signedReq, err := sig0.SignMessage(req, clientKey.PublicKey, clientKey.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		wireReq := &dns.Msg{Data: bytes.Clone(signedReq.Data)}
		if err := wireReq.Unpack(); err != nil {
			t.Fatal(err)
		}

		res := h.Handle(context.Background(), stubResponseWriter{}, wireReq)
		if res == nil || res.Status != StatusProcessed || res.Message == nil || res.Message.Rcode != dns.RcodeSuccess {
			t.Fatalf("UpdateHandler.Handle got status=%v msg=%+v err=%v", res.Status, res.Message, res.Error)
		}
		got := receivedUpdates()
		if len(got) != 1 {
			t.Fatalf("authoritative server received %d TSIG updates, want 1", len(got))
		}
		for _, p := range got[0].Pseudo {
			if _, isSIG0 := p.(*dns.SIG); isSIG0 {
				t.Fatal("upstream UPDATE carried a SIG(0) pseudo-RR when TSIG was configured")
			}
		}
	})

	t.Run("srp_handler", func(t *testing.T) {
		before := len(receivedUpdates())
		h := NewSRPHandler()
		h.SetLogger(logging.NewLogger("error"))
		t.Cleanup(h.Shutdown)
		if err := h.Setup(map[string]any{
			"upstream_zone":           srpTestZone,
			"upstream":                authAddr,
			"advertise_browse_domain": false,
			"tsig": map[string]any{
				"name":      "proxy-tsig.test.",
				"algorithm": "hmac-sha256",
				"secret":    secret,
			},
		}); err != nil {
			t.Fatalf("SRPHandler.Setup: %v", err)
		}

		id := newSRPTestIdentity(t)
		const host = "tsighost." + srpTestZone
		built := buildSRPUpdate(t, srpTestZone, id, host, []string{"192.0.2.77"}, oneWidgetInstance(), 120, 600, host)
		if err := built.Pack(); err != nil {
			t.Fatal(err)
		}
		wireReq := &dns.Msg{Data: bytes.Clone(built.Data)}
		if err := wireReq.Unpack(); err != nil {
			t.Fatal(err)
		}

		res := h.Handle(context.Background(), stubTCPResponseWriter{}, wireReq)
		if res == nil || res.Status != StatusProcessed || res.Message == nil || res.Message.Rcode != dns.RcodeSuccess {
			t.Fatalf("SRPHandler.Handle got status=%v msg=%+v err=%v", res.Status, res.Message, res.Error)
		}
		if after := len(receivedUpdates()); after <= before {
			t.Fatalf("expected SRP handler to forward TSIG-signed UPDATE(s) upstream, count stayed %d", after)
		}
	})
}
