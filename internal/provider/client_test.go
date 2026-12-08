package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// testTransferLimit differs from tokenTTL, so a token's lifetime shows which of
// the two it got.
const testTransferLimit = 10 * time.Minute

func newTestClient(t *testing.T, baseURL string) *client {
	t.Helper()
	return newTestClientWithLimit(t, baseURL, testTransferLimit)
}

func newTestClientWithLimit(t *testing.T, baseURL string, transferLimit time.Duration) *client {
	t.Helper()
	key := newP256(t)
	c, err := newClient(baseURL, sec1PEM(t, key), nextcloudAudience, transferLimit, discardLogger())
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	return c
}

func (c *client) parseToken(t *testing.T, token string) (jose.Header, map[string]any) {
	t.Helper()
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse token: %v", err)
	}
	pub := parsePublicKeyPEM(t, c.publicKeyPEM)
	var claims map[string]any
	if err := tok.Claims(pub, &claims); err != nil {
		t.Fatalf("verify claims: %v", err)
	}
	return tok.Headers[0], claims
}

func parsePublicKeyPEM(t *testing.T, pemStr string) *ecdsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		t.Fatal("public key PEM does not decode")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key is %T, want *ecdsa.PublicKey", pub)
	}
	return ec
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNewNextcloudRejectsBadInput(t *testing.T) {
	key := newP256(t)
	t.Run("bad url", func(t *testing.T) {
		if _, err := NewNextcloud("not-absolute", sec1PEM(t, key), 30*time.Second, discardLogger()); err == nil {
			t.Error("expected error for non-absolute base URL")
		}
	})
	t.Run("bad key", func(t *testing.T) {
		if _, err := NewNextcloud("https://x.example", "garbage", 30*time.Second, discardLogger()); err == nil {
			t.Error("expected error for invalid key")
		}
	})
}

// TestNextcloudAudience pins the aud claim NewNextcloud mints — the trust identity
// the Nextcloud plugin's validator requires. It constructs through the public
// backend constructor and replaces the former constant assertion, now that aud is
// a per-backend field.
func TestNextcloudAudience(t *testing.T) {
	key := newP256(t)
	svc, err := NewNextcloud("https://provider.example", sec1PEM(t, key), 30*time.Second, discardLogger())
	if err != nil {
		t.Fatalf("NewNextcloud: %v", err)
	}
	c := svc.(*client)
	token, err := c.createToken("s1", "a@b.c", "download", ClientMeta{})
	if err != nil {
		t.Fatalf("createToken: %v", err)
	}
	if _, claims := c.parseToken(t, token); claims["aud"] != "atrium-plugin-nextcloud" {
		t.Errorf("aud = %v, want atrium-plugin-nextcloud", claims["aud"])
	}
}

func TestCreateTokenContract(t *testing.T) {
	c := newTestClient(t, "https://provider.example")
	token, err := c.createToken("share-1", "User@Example.com", "download", ClientMeta{IP: "203.0.113.5", XFF: "203.0.113.5, 10.0.0.1"})
	if err != nil {
		t.Fatalf("createToken: %v", err)
	}
	header, claims := c.parseToken(t, token)

	if header.Algorithm != string(jose.ES256) {
		t.Errorf("alg = %q, want ES256", header.Algorithm)
	}
	for _, k := range []string{"iss", "aud", "iat", "exp", "action", "share_id", "email", "ip", "xff"} {
		if _, ok := claims[k]; !ok {
			t.Errorf("claim %q missing", k)
		}
	}
	if claims["iss"] != tokenIssuer || claims["aud"] != c.audience {
		t.Errorf("iss/aud = %v/%v, want %s/%s", claims["iss"], claims["aud"], tokenIssuer, c.audience)
	}
}

// TestCreateTokenLifetime pins the lifetime per action: the plugin checks an
// upload token only after the whole body has arrived, so it lives as long as the
// transfer limit; every other token keeps the short TTL.
func TestCreateTokenLifetime(t *testing.T) {
	c := newTestClient(t, "https://provider.example")
	for action, want := range map[string]time.Duration{
		"upload":        testTransferLimit,
		"download":      tokenTTL,
		"download-file": tokenTTL,
		"list-folder":   tokenTTL,
		"list-shares":   tokenTTL,
		"healthcheck":   tokenTTL,
	} {
		token, err := c.createToken("s1", "a@b.c", action, ClientMeta{})
		if err != nil {
			t.Fatalf("createToken(%s): %v", action, err)
		}
		_, claims := c.parseToken(t, token)
		if d := claims["exp"].(float64) - claims["iat"].(float64); d != want.Seconds() {
			t.Errorf("%s: exp-iat = %vs, want %vs", action, d, want.Seconds())
		}
	}
}

func TestCreateTokenOmitsEmptyClaims(t *testing.T) {
	c := newTestClient(t, "https://provider.example")
	// list-shares carries no share_id; healthcheck carries neither share_id nor email.
	token, err := c.createToken("", "user@example.com", "list-shares", ClientMeta{})
	if err != nil {
		t.Fatalf("createToken: %v", err)
	}
	_, claims := c.parseToken(t, token)
	for _, absent := range []string{"share_id", "ip", "xff"} {
		if _, ok := claims[absent]; ok {
			t.Errorf("claim %q should be omitted when empty", absent)
		}
	}
	if _, ok := claims["email"]; !ok {
		t.Error("email should be present")
	}
}

// assertBearerAction verifies the request carries a parseable ES256 bearer token
// whose action claim matches wantAction. UnsafeClaimsWithoutVerification is fine
// here: the stub only inspects the action, it does not trust the token.
func assertBearerAction(t *testing.T, r *http.Request, wantAction string) {
	t.Helper()
	authz := r.Header.Get("Authorization")
	if !strings.HasPrefix(authz, "Bearer ") {
		t.Errorf("missing bearer token: %q", authz)
		return
	}
	tok, err := jwt.ParseSigned(strings.TrimPrefix(authz, "Bearer "), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Errorf("token not ES256/parseable: %v", err)
		return
	}
	var claims map[string]any
	_ = tok.UnsafeClaimsWithoutVerification(&claims)
	if claims["action"] != wantAction {
		t.Errorf("action = %v, want %s", claims["action"], wantAction)
	}
}

func providerStub(t *testing.T, wantAction string, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertBearerAction(t, r, wantAction)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestMapError is the single, white-box test of the status and code → sentinel
// choke-point every Client method funnels non-2xx responses through. The
// per-method tests below no longer re-assert this table; they only keep each
// method's real HTTP error path (and its action claim) exercised.
func TestMapError(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		code    string
		wantErr error
		wantMsg string // when set, the exact message, which logs and docs rely on
	}{
		{"expired token", http.StatusForbidden, "token_expired", ErrTokenRejected, "provider rejected the core token: 403 token_expired"},
		{"plugin capping the lifetime", http.StatusForbidden, "ttl_exceeded", ErrTokenRejected, ""},
		{"no trust", http.StatusForbidden, "trust_not_configured", ErrTokenRejected, ""},
		{"recipient denied", http.StatusForbidden, "upload_forbidden", ErrForbidden, ""},
		{"403 without a code stays a denial", http.StatusForbidden, "", ErrForbidden, ""},
		{"not found", http.StatusNotFound, "folder_not_found", ErrShareNotFound, ""},
		{"gone", http.StatusGone, "download_limit_reached", ErrShareGone, ""},
		{"unexpected", http.StatusRequestEntityTooLarge, "", ErrUnexpectedStatus, "unexpected provider response: 413"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mapError(tc.status, tc.code)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("mapError(%d, %q) = %v, want %v", tc.status, tc.code, err, tc.wantErr)
			}
			if errors.Is(err, ErrTokenRejected) && errors.Is(err, ErrForbidden) {
				t.Error("a rejected token must not count as a denial")
			}
			var se *StatusError
			if !errors.As(err, &se) || se.Status != tc.status || se.Code != tc.code {
				t.Errorf("err = %#v, want a StatusError carrying %d %q", err, tc.status, tc.code)
			}
			if tc.wantMsg != "" && err.Error() != tc.wantMsg {
				t.Errorf("message = %q, want %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

func TestErrorCode(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"plugin error":        {`{"error":"token_expired"}`, "token_expired"},
		"html error page":     {`<html><body>413 Request Entity Too Large</body></html>`, ""},
		"empty":               {``, ""},
		"code past the bound": {`{"pad":"` + strings.Repeat("x", 2<<10) + `","error":"token_expired"}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := errorCode(strings.NewReader(tc.body)); got != tc.want {
				t.Errorf("errorCode = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestListSharesStatusMapping keeps ListShares' 200 JSON-decode path under test
// (the only place it is covered) and, via providerStub, the "list-shares" action
// claim. The error-status mapping is covered centrally by TestMapErrorStatus.
func TestListSharesStatusMapping(t *testing.T) {
	srv := providerStub(t, "list-shares", http.StatusOK, `[{"id":"s1","recipient_email":"a@b.c"}]`)
	c := newTestClient(t, srv.URL)
	shares, err := c.ListShares(context.Background(), "a@b.c")
	if err != nil {
		t.Fatalf("ListShares: %v", err)
	}
	if len(shares) != 1 || shares[0].ID != "s1" {
		t.Errorf("shares = %+v, want one share s1", shares)
	}
}

func TestDownloadStreamsContent(t *testing.T) {
	const payload = "the file body streamed straight through"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/shares/s1/content" {
			t.Errorf("got %s %s, want GET /api/v1/shares/s1/content", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="doc.pdf"`)
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(srv.Close)

	c := newTestClient(t, srv.URL)
	content, err := c.Download(context.Background(), "s1", "a@b.c")
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	defer content.Body.Close()
	if content.ContentType != "application/pdf" || content.ContentDisposition != `attachment; filename="doc.pdf"` {
		t.Errorf("headers = %q / %q", content.ContentType, content.ContentDisposition)
	}
	got, _ := io.ReadAll(content.Body)
	if string(got) != payload {
		t.Errorf("body = %q, want %q", got, payload)
	}
}

// TestDownloadStatusMapping keeps Download's real HTTP error path and its
// "download" action claim (asserted only in providerStub) under test with one
// representative status; the full status → sentinel table is TestMapErrorStatus.
func TestDownloadStatusMapping(t *testing.T) {
	srv := providerStub(t, "download", http.StatusForbidden, "backend detail that must not leak")
	c := newTestClient(t, srv.URL)
	if _, err := c.Download(context.Background(), "s1", "a@b.c"); !errors.Is(err, ErrForbidden) {
		t.Errorf("err = %v, want ErrForbidden", err)
	}
}

func TestUploadForwardsBodyAndHeaders(t *testing.T) {
	const payload = "uploaded bytes"
	var gotBody, gotName, gotType, gotMtime, gotMethod, gotPath, gotQueryPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotQueryPath = r.URL.Query().Get("path")
		gotName = r.Header.Get("X-Atrium-Filename")
		gotMtime = r.Header.Get("X-Atrium-Mtime")
		gotType = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)

	c := newTestClient(t, srv.URL)
	err := c.Upload(context.Background(), "s1", "a@b.c", "report.txt", "text/plain", "docs/inbox", "1577836800", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/shares/s1/upload" {
		t.Errorf("got %s %s, want POST /api/v1/shares/s1/upload", gotMethod, gotPath)
	}
	if gotQueryPath != "docs/inbox" {
		t.Errorf("forwarded path = %q, want docs/inbox", gotQueryPath)
	}
	if gotName != "report.txt" || gotType != "text/plain" || gotBody != payload {
		t.Errorf("forwarded name/type/body = %q / %q / %q", gotName, gotType, gotBody)
	}
	if gotMtime != "1577836800" {
		t.Errorf("forwarded mtime = %q, want 1577836800", gotMtime)
	}
}

func TestUploadOmitsEmptyMtime(t *testing.T) {
	sent := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sent = r.Header["X-Atrium-Mtime"]
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)

	c := newTestClient(t, srv.URL)
	if err := c.Upload(context.Background(), "s1", "a@b.c", "f.txt", "text/plain", "", "", strings.NewReader("x")); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if sent {
		t.Error("X-Atrium-Mtime sent for an empty mtime, want it omitted")
	}
}

// TestUploadStatusMapping keeps Upload's real HTTP error path, including reading
// the plugin's code, and its "upload" action claim (asserted only in
// providerStub) under test with one representative response; the full table is
// TestMapError.
func TestUploadStatusMapping(t *testing.T) {
	srv := providerStub(t, "upload", http.StatusForbidden, `{"error":"token_expired"}`)
	c := newTestClient(t, srv.URL)
	err := c.Upload(context.Background(), "s1", "a@b.c", "f.txt", "text/plain", "", "", strings.NewReader("x"))
	if !errors.Is(err, ErrTokenRejected) {
		t.Errorf("err = %v, want ErrTokenRejected", err)
	}
}

// trickle is an upload body from a slow client: a byte at a time, never ending.
// It has to keep delivering, because after a cancel the transport still waits
// for its pending body read before it returns.
type trickle struct{}

func (trickle) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	time.Sleep(5 * time.Millisecond)
	p[0] = 'x'
	return 1, nil
}

// TestTransferLimit covers the deadline every file transfer runs under. Its own
// cause tells it apart from any other deadline, such as a dial timeout, which
// also matches context.DeadlineExceeded.
func TestTransferLimit(t *testing.T) {
	// The plugin waits for a body the client never finishes.
	drain := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	t.Cleanup(drain.Close)

	t.Run("upload cut by the limit", func(t *testing.T) {
		c := newTestClientWithLimit(t, drain.URL, 50*time.Millisecond)
		err := c.Upload(context.Background(), "s1", "a@b.c", "f.bin", "application/octet-stream", "", "", trickle{})
		if !errors.Is(err, ErrTransferTooLong) {
			t.Errorf("err = %v, want ErrTransferTooLong", err)
		}
	})

	t.Run("another deadline is not the limit", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		c := newTestClientWithLimit(t, drain.URL, time.Minute)
		err := c.Upload(ctx, "s1", "a@b.c", "f.bin", "application/octet-stream", "", "", trickle{})
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrTransferTooLong) {
			t.Errorf("err = %v, want context.DeadlineExceeded without ErrTransferTooLong", err)
		}
	})

	t.Run("download cut mid-stream", func(t *testing.T) {
		stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		t.Cleanup(stall.Close)
		c := newTestClientWithLimit(t, stall.URL, 50*time.Millisecond)
		content, err := c.Download(context.Background(), "s1", "a@b.c")
		if err != nil {
			t.Fatalf("Download: %v", err)
		}
		defer content.Body.Close()
		if _, err := io.ReadAll(content.Body); !errors.Is(err, ErrTransferTooLong) {
			t.Errorf("read err = %v, want ErrTransferTooLong", err)
		}
	})
}

func TestListFolder(t *testing.T) {
	t.Run("sub-path is forwarded and the listing decoded", func(t *testing.T) {
		var gotPath, gotQueryPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assertBearerAction(t, r, "list-folder")
			gotPath, gotQueryPath = r.URL.Path, r.URL.Query().Get("path")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"is_file":false,"entries":[{"id":"42","name":"report.pdf","is_folder":false,"is_own":true}]}`)
		}))
		t.Cleanup(srv.Close)

		c := newTestClient(t, srv.URL)
		listing, err := c.ListFolder(context.Background(), "s1", "a@b.c", "docs/sub")
		if err != nil {
			t.Fatalf("ListFolder: %v", err)
		}
		if gotPath != "/api/v1/shares/s1/folder" || gotQueryPath != "docs/sub" {
			t.Errorf("got %s ?path=%q, want /api/v1/shares/s1/folder ?path=docs/sub", gotPath, gotQueryPath)
		}
		if listing.IsFile || len(listing.Entries) != 1 || listing.Entries[0].Name != "report.pdf" {
			t.Errorf("listing = %+v, want one entry report.pdf", listing)
		}
	})

	t.Run("empty path omits the query", func(t *testing.T) {
		var gotRawQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRawQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"is_file":false,"entries":[]}`)
		}))
		t.Cleanup(srv.Close)

		c := newTestClient(t, srv.URL)
		if _, err := c.ListFolder(context.Background(), "s1", "a@b.c", ""); err != nil {
			t.Fatalf("ListFolder: %v", err)
		}
		if gotRawQuery != "" {
			t.Errorf("raw query = %q, want empty for a root listing", gotRawQuery)
		}
	})
}

func TestDownloadFolderFile(t *testing.T) {
	const payload = "nested file body streamed through"
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertBearerAction(t, r, "download-file")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="nested.pdf"`)
		_, _ = io.WriteString(w, payload)
	}))
	t.Cleanup(srv.Close)

	c := newTestClient(t, srv.URL)
	content, err := c.DownloadFolderFile(context.Background(), "s1", "f7", "a@b.c")
	if err != nil {
		t.Fatalf("DownloadFolderFile: %v", err)
	}
	defer content.Body.Close()
	if gotPath != "/api/v1/shares/s1/folder/f7/content" {
		t.Errorf("path = %q, want /api/v1/shares/s1/folder/f7/content", gotPath)
	}
	if content.ContentType != "application/pdf" || content.ContentDisposition != `attachment; filename="nested.pdf"` {
		t.Errorf("headers = %q / %q", content.ContentType, content.ContentDisposition)
	}
	if got, _ := io.ReadAll(content.Body); string(got) != payload {
		t.Errorf("body = %q, want %q", got, payload)
	}
}

func TestHealthCheck(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		srv := providerStub(t, "healthcheck", http.StatusOK, `{"status":"ok"}`)
		c := newTestClient(t, srv.URL)
		if err := c.HealthCheck(context.Background()); err != nil {
			t.Fatalf("HealthCheck: %v", err)
		}
	})
	t.Run("trust not configured", func(t *testing.T) {
		srv := providerStub(t, "healthcheck", http.StatusForbidden, `{"error":"trust_not_configured"}`)
		c := newTestClient(t, srv.URL)
		err := c.HealthCheck(context.Background())
		if !errors.Is(err, ErrTrustNotConfigured) {
			t.Fatalf("err = %v, want ErrTrustNotConfigured", err)
		}
		// The diagnostic must include the public key to install on the provider.
		// The backend-specific install command lives in the provider's own docs,
		// so the core message stays storage-agnostic.
		if !strings.Contains(err.Error(), "BEGIN PUBLIC KEY") {
			t.Errorf("diagnostic message not actionable: %v", err)
		}
	})
}

func TestMetaFromRequest(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "198.51.100.9:54321"
	r.Header.Set("X-Forwarded-For", "198.51.100.9, 10.0.0.2")
	meta := MetaFromRequest(r)
	if meta.IP != "198.51.100.9" {
		t.Errorf("IP = %q, want host without port", meta.IP)
	}
	if meta.XFF != "198.51.100.9, 10.0.0.2" {
		t.Errorf("XFF = %q", meta.XFF)
	}
}
