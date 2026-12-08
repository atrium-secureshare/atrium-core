package provider

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Trust-boundary constants shared with the backend's JWT validator, which pins
// the same issuer. The audience is per-backend and lives on the client (see the
// audience field) rather than here, so each backend can require its own aud.
const (
	tokenIssuer = "atrium-core"
	// tokenTTL is deliberately short: a token is in flight for a single hop, so a
	// tight window bounds replay without needing revocation. Upload tokens are
	// the exception (see createToken).
	tokenTTL = 30 * time.Second
)

// client is the shared REST base every backend uses to reach a storage provider
// speaking the Atrium plugin REST API, signing each request with a fresh ES256
// JWT. Control-plane calls use a short-timeout HTTP client; file transfers use a
// separate one, bounded per transfer by transferLimit (see stream). A backend is
// a thin constructor over this base (see nextcloud.go); one with a differing
// method embeds *client and overrides it. It implements Service.
type client struct {
	baseURL       string
	signer        jose.Signer
	httpClient    *http.Client
	streamClient  *http.Client
	transferLimit time.Duration
	logger        *slog.Logger
	publicKeyPEM  string
	// audience is the aud claim minted into every token, the trust identity the
	// backend's validator pins. Set once per backend by the constructor.
	audience string
}

// newClient builds the shared REST base for the backend at baseURL with the given
// audience, signing requests with the P-256 key from privateKeyPEM. It fails fast
// on a non-absolute URL or unusable key. Backends call it from their constructor
// rather than exposing it, so a backend is always reached through its typed entry
// point (see NewNextcloud).
func newClient(baseURL, privateKeyPEM, audience string, transferLimit time.Duration, logger *slog.Logger) (*client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || !u.IsAbs() {
		return nil, fmt.Errorf("provider base URL must be absolute: %q", baseURL)
	}

	key, err := LoadPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	signer, err := newSigner(key)
	if err != nil {
		return nil, err
	}
	pub, err := PublicKeyPEM(key)
	if err != nil {
		return nil, err
	}

	return &client{
		baseURL:       u.String(),
		signer:        signer,
		httpClient:    &http.Client{Timeout: 10 * time.Second},
		streamClient:  &http.Client{},
		transferLimit: transferLimit,
		logger:        logger,
		publicKeyPEM:  pub,
		audience:      audience,
	}, nil
}

// newSigner builds an ES256 JWT signer for key.
func newSigner(key *ecdsa.PrivateKey) (jose.Signer, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return nil, fmt.Errorf("create provider JWT signer: %w", err)
	}
	return signer, nil
}

// PublicKeyPEM returns the PKIX/SPKI PEM of the signing key's public half.
func (c *client) PublicKeyPEM() string { return c.publicKeyPEM }

// createToken mints a fresh ES256 JWT for a single provider call. Empty optional
// claims are omitted (e.g. list-shares has no share_id).
func (c *client) createToken(shareID, email, action string, meta ClientMeta) (string, error) {
	// The plugin can check an upload token only after PHP has read the whole
	// body, so it has to outlive the transfer.
	ttl := tokenTTL
	if action == "upload" {
		ttl = c.transferLimit
	}
	now := time.Now()
	claims := map[string]any{
		"iss":    tokenIssuer,
		"aud":    c.audience,
		"iat":    now.Unix(),
		"exp":    now.Add(ttl).Unix(),
		"action": action,
	}
	if shareID != "" {
		claims["share_id"] = shareID
	}
	if email != "" {
		claims["email"] = email
	}
	if meta.IP != "" {
		claims["ip"] = meta.IP
	}
	if meta.XFF != "" {
		claims["xff"] = meta.XFF
	}

	token, err := jwt.Signed(c.signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("sign provider token: %w", err)
	}
	return token, nil
}

// request signs and performs a request for action. On 2xx it returns the response
// with the body open (caller closes it); a non-2xx is mapped to a *StatusError and
// the body closed, so the provider's body never reaches callers.
func (c *client) request(ctx context.Context, client *http.Client, method, path, shareID, email, action string, body io.Reader, headers map[string]string) (*http.Response, error) {
	token, err := c.createToken(shareID, email, action, MetaFromContext(ctx))
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("build provider request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call provider %s %s: %w", method, path, err)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, nil
	}
	code := errorCode(resp.Body)
	resp.Body.Close()
	return nil, mapError(resp.StatusCode, code)
}

// do performs a control-plane request (no body) on the short-timeout client.
func (c *client) do(ctx context.Context, method, path, shareID, email, action string) (*http.Response, error) {
	return c.request(ctx, c.httpClient, method, path, shareID, email, action, nil, nil)
}

// stream performs a file transfer on the stream client, bounded as a whole by
// transferLimit. The deadline carries ErrTransferTooLong as its cause because a
// dial timeout matches context.DeadlineExceeded too. On success, closing the
// body releases the deadline.
func (c *client) stream(ctx context.Context, method, path, shareID, email, action string, body io.Reader, headers map[string]string) (*http.Response, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, c.transferLimit, ErrTransferTooLong)
	resp, err := c.request(ctx, c.streamClient, method, path, shareID, email, action, body, headers)
	if err != nil {
		err = transferError(ctx, err)
		cancel()
		return nil, err
	}
	resp.Body = &transferBody{ReadCloser: resp.Body, ctx: ctx, cancel: cancel}
	return resp, nil
}

// transferError marks err with ErrTransferTooLong if the transfer deadline ended
// ctx. net/http surfaces the cause itself on some paths only.
func transferError(ctx context.Context, err error) error {
	if errors.Is(err, ErrTransferTooLong) || !errors.Is(context.Cause(ctx), ErrTransferTooLong) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrTransferTooLong, err)
}

// transferBody is a streamed response body under the transfer deadline.
type transferBody struct {
	io.ReadCloser
	ctx    context.Context
	cancel context.CancelFunc
}

func (b *transferBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = transferError(b.ctx, err)
	}
	return n, err
}

func (b *transferBody) Close() error {
	b.cancel()
	return b.ReadCloser.Close()
}

// errorCode returns the code of the provider's {"error": code} body, read from
// at most 1 KiB so a large error page is not read whole. Any other body yields "".
func errorCode(body io.Reader) string {
	var v struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(body, 1<<10)).Decode(&v)
	return v.Error
}

// mapError maps a non-2xx provider response to a *StatusError wrapping a
// sentinel, so backend internals never leak to recipients. A 403 denies the
// recipient unless its code says the token was rejected, so an unknown code
// still reaches the audit trail.
func mapError(status int, code string) error {
	err := ErrUnexpectedStatus
	switch {
	case status == http.StatusForbidden && tokenRejected(code):
		err = ErrTokenRejected
	case status == http.StatusForbidden:
		err = ErrForbidden
	case status == http.StatusNotFound:
		err = ErrShareNotFound
	case status == http.StatusGone:
		err = ErrShareGone
	}
	return &StatusError{Err: err, Status: status, Code: code}
}

// tokenRejected reports whether a 403 code from the plugin's token validation
// says it refused the core's token rather than the recipient. Each one points at
// the operator: clock skew, an outdated plugin or a key mismatch.
func tokenRejected(code string) bool {
	switch code {
	case "trust_not_configured", "invalid_signature", "invalid_token", "token_expired",
		"token_not_yet_valid", "invalid_issuer", "invalid_audience", "missing_exp",
		"missing_iat", "ttl_exceeded":
		return true
	}
	return false
}

// Download opens the file content for a share, streamed under the transfer
// limit; the caller closes Content.Body.
func (c *client) Download(ctx context.Context, shareID, email string) (*Content, error) {
	resp, err := c.stream(ctx, http.MethodGet,
		"/api/v1/shares/"+url.PathEscape(shareID)+"/content", shareID, email, "download", nil, nil)
	if err != nil {
		return nil, err
	}
	return &Content{
		Body:               resp.Body,
		ContentType:        resp.Header.Get("Content-Type"),
		ContentDisposition: resp.Header.Get("Content-Disposition"),
		ContentLength:      resp.ContentLength,
	}, nil
}

// Upload streams a file body into a share at the given relative path (empty for
// the share root). The body is sent chunked, so nothing is buffered in the core;
// the provider authorizes and resolves the target traversal-safely. An empty
// mtime sends no X-Atrium-Mtime header.
func (c *client) Upload(ctx context.Context, shareID, email, filename, contentType, path, mtime string, body io.Reader) error {
	p := "/api/v1/shares/" + url.PathEscape(shareID) + "/upload"
	if path != "" {
		p += "?path=" + url.QueryEscape(path)
	}
	resp, err := c.stream(ctx, http.MethodPost,
		p, shareID, email, "upload", body, map[string]string{
			"Content-Type":      contentType,
			"X-Atrium-Filename": filename,
			"X-Atrium-Mtime":    mtime,
		})
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// ListFolder browses a shared folder at the given relative path (empty for the
// share root). The provider applies the mode and resolves the path
// traversal-safely, so the core forwards the result; a file path comes back with
// IsFile true.
func (c *client) ListFolder(ctx context.Context, shareID, email, path string) (*FolderListing, error) {
	p := "/api/v1/shares/" + url.PathEscape(shareID) + "/folder"
	if path != "" {
		p += "?path=" + url.QueryEscape(path)
	}
	resp, err := c.do(ctx, http.MethodGet, p, shareID, email, "list-folder")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var listing FolderListing
	if err := json.NewDecoder(resp.Body).Decode(&listing); err != nil {
		return nil, fmt.Errorf("decode provider folder listing: %w", err)
	}
	return &listing, nil
}

// DownloadFolderFile opens one file within a shared folder for streaming; the
// provider enforces child ownership. The caller closes Content.Body.
func (c *client) DownloadFolderFile(ctx context.Context, shareID, fileID, email string) (*Content, error) {
	resp, err := c.stream(ctx, http.MethodGet,
		"/api/v1/shares/"+url.PathEscape(shareID)+"/folder/"+url.PathEscape(fileID)+"/content",
		shareID, email, "download-file", nil, nil)
	if err != nil {
		return nil, err
	}
	return &Content{
		Body:               resp.Body,
		ContentType:        resp.Header.Get("Content-Type"),
		ContentDisposition: resp.Header.Get("Content-Disposition"),
		ContentLength:      resp.ContentLength,
	}, nil
}

// ListShares returns the shares the provider holds for the given recipient.
func (c *client) ListShares(ctx context.Context, email string) ([]Share, error) {
	resp, err := c.do(ctx, http.MethodGet, "/api/v1/shares", "", email, "list-shares")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var shares []Share
	if err := json.NewDecoder(resp.Body).Decode(&shares); err != nil {
		return nil, fmt.Errorf("decode provider shares: %w", err)
	}
	return shares, nil
}

// HealthCheck sends a signed healthcheck to verify the trust relationship. A 403
// means the provider lacks the core public key: the error wraps
// ErrTrustNotConfigured and includes the provider's code and the key to install.
func (c *client) HealthCheck(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, "/api/v1/health", "", "", "healthcheck")
	if err != nil {
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrTokenRejected) {
			return fmt.Errorf("%w (%v); install this core public key on the provider:\n%s",
				ErrTrustNotConfigured, err, c.publicKeyPEM)
		}
		return err
	}
	resp.Body.Close()
	return nil
}
