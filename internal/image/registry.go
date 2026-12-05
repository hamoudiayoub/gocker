package image

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// dockerHubRegistry serves docker.io.
	dockerHubRegistry = "registry-1.docker.io"
	userAgent         = "gocker"
	maxErrorBody      = 64 << 10
	maxTokenSize      = 1 << 20
)

// defaultHTTPClient talks to registries. There is no overall timeout (layers
// can be large): requests are bounded by the caller's context and by the
// response header timeout. Proxies come from the environment.
var defaultHTTPClient = &http.Client{Transport: newTransport()}

func newTransport() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 60 * time.Second
	return t
}

// registry is a distribution API v2 client for one repository. It is safe
// for concurrent use: the Bearer token is shared between requests.
type registry struct {
	client *http.Client
	ref    Reference
	// base is "https://registry-1.docker.io" or "http://localhost:5000".
	base     string
	insecure bool

	mu    sync.Mutex
	token string
}

func newRegistry(client *http.Client, ref Reference) *registry {
	host, scheme := ref.Domain, "https"
	if host == defaultDomain {
		host = dockerHubRegistry
	}
	insecure := isLocalHost(ref.Domain)
	if insecure {
		scheme = "http"
	}
	return &registry{client: client, ref: ref, base: scheme + "://" + host, insecure: insecure}
}

// isLocalHost reports whether hostport ("localhost:5000", "[::1]",
// "127.0.0.1:41234") names the local machine: such registries are reached
// over plain HTTP.
func isLocalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

func (r *registry) url(kind, reference string) string {
	return r.base + "/v2/" + r.ref.Path + "/" + kind + "/" + reference
}

// fetchedManifest is a manifest or index as served, with its verified digest.
type fetchedManifest struct {
	mediaType string
	body      []byte
	digest    string
}

// manifest fetches reference (a tag or a digest) and verifies its digest:
// a manifest asked by digest must hash to it, one asked by tag must match
// the Docker-Content-Digest header when the registry sends one. what names
// the manifest in errors ("manifest for alpine:3.20").
func (r *registry) manifest(ctx context.Context, reference, what string) (*fetchedManifest, error) {
	resp, err := r.get(ctx, r.url("manifests", reference), acceptManifests)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, r.statusError(resp, what)
	}
	defer resp.Body.Close()
	body, err := readLimited(resp.Body, maxManifestSize)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", what, err)
	}
	digest := digestOf(body)
	if validDigest(reference) {
		if digest != reference {
			return nil, fmt.Errorf("%s: %w: content is %s", what, errDigestMismatch, digest)
		}
	} else if h := resp.Header.Get("Docker-Content-Digest"); strings.HasPrefix(h, "sha256:") && h != digest {
		return nil, fmt.Errorf("%s: %w: registry announced %s, content is %s", what, errDigestMismatch, h, digest)
	}
	mt := resp.Header.Get("Content-Type")
	if parsed, _, err := mime.ParseMediaType(mt); err == nil {
		mt = parsed
	}
	return &fetchedManifest{mediaType: mt, body: body, digest: digest}, nil
}

// blob opens blob digest. The caller verifies the content and closes it.
func (r *registry) blob(ctx context.Context, digest string) (io.ReadCloser, error) {
	resp, err := r.get(ctx, r.url("blobs", digest), "")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, r.statusError(resp, "blob "+digest)
	}
	return resp.Body, nil
}

// get sends a GET request with the current token. On 401 it answers the
// WWW-Authenticate challenge once and retries; a second 401 is returned to
// the caller (access denied).
func (r *registry) get(ctx context.Context, u, accept string) (*http.Response, error) {
	token := r.currentToken()
	resp, err := r.send(ctx, u, accept, token)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	drain(resp)
	if err := r.authenticate(ctx, challenge, token); err != nil {
		return nil, err
	}
	return r.send(ctx, u, accept, r.currentToken())
}

func (r *registry) send(ctx context.Context, u, accept, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("registry %s: %w", r.ref.Domain, err)
	}
	return resp, nil
}

func (r *registry) currentToken() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.token
}

// authenticate fetches an anonymous Bearer token for the challenge, unless
// another request already replaced the token used (one fetch for many
// parallel layer downloads).
func (r *registry) authenticate(ctx context.Context, challenge, used string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.token != used {
		return nil
	}
	scheme, params := parseChallenge(challenge)
	switch {
	case strings.EqualFold(scheme, "bearer"):
	case scheme == "":
		return fmt.Errorf("registry %s: authentication required (HTTP 401 without a WWW-Authenticate challenge)", r.ref.Domain)
	default:
		return fmt.Errorf("registry %s requires %s authentication, which gocker does not support (anonymous Bearer tokens only)", r.ref.Domain, scheme)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || params["realm"] == "" || realm.Host == "" {
		return fmt.Errorf("registry %s: invalid token realm %q in challenge", r.ref.Domain, params["realm"])
	}
	if realm.Scheme != "https" && !(realm.Scheme == "http" && (r.insecure || isLocalHost(realm.Host))) {
		return fmt.Errorf("registry %s: refusing token realm %q (not https)", r.ref.Domain, params["realm"])
	}
	q := realm.Query()
	if svc := params["service"]; svc != "" {
		q.Set("service", svc)
	}
	scope := params["scope"]
	if scope == "" {
		scope = "repository:" + r.ref.Path + ":pull"
	}
	q.Set("scope", scope)
	realm.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("get registry token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return fmt.Errorf("get registry token from %s: HTTP %d: %s", realm.Host, resp.StatusCode, errorDetail(resp.StatusCode, body))
	}
	body, err := readLimited(resp.Body, maxTokenSize)
	if err != nil {
		return fmt.Errorf("read registry token: %w", err)
	}
	var tr struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return fmt.Errorf("parse registry token: %w", err)
	}
	token := tr.Token
	if token == "" {
		token = tr.AccessToken
	}
	if token == "" {
		return fmt.Errorf("registry %s: token response holds no token", r.ref.Domain)
	}
	r.token = token
	return nil
}

// parseChallenge parses a WWW-Authenticate header such as
// `Bearer realm="https://auth.docker.io/token",service="registry.docker.io"`.
// Parameter names are lower-cased; quoted values may contain commas and
// backslash escapes.
func parseChallenge(h string) (scheme string, params map[string]string) {
	h = strings.TrimSpace(h)
	params = map[string]string{}
	i := strings.IndexAny(h, " \t")
	if i < 0 {
		return h, params
	}
	scheme, rest := h[:i], h[i+1:]
	for {
		rest = strings.TrimLeft(rest, " \t,")
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			return scheme, params
		}
		key := strings.ToLower(strings.TrimSpace(rest[:eq]))
		rest = strings.TrimLeft(rest[eq+1:], " \t")
		var val strings.Builder
		if strings.HasPrefix(rest, `"`) {
			j := 1
			for ; j < len(rest) && rest[j] != '"'; j++ {
				if rest[j] == '\\' && j+1 < len(rest) {
					j++
				}
				val.WriteByte(rest[j])
			}
			rest = rest[min(j+1, len(rest)):]
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			val.WriteString(strings.TrimSpace(rest[:end]))
			rest = rest[end:]
		}
		params[key] = val.String()
	}
}

// statusError turns a non-200 response into an error and closes it. what
// names the object asked for ("manifest for alpine:nope", "blob sha256:...").
func (r *registry) statusError(resp *http.Response, what string) error {
	return &statusErr{code: resp.StatusCode, err: r.statusMessage(resp, what)}
}

// statusErr is a registry answer other than 200, with its HTTP status code
// (used to decide whether a download is worth retrying).
type statusErr struct {
	code int
	err  error
}

func (e *statusErr) Error() string { return e.err.Error() }
func (e *statusErr) Unwrap() error { return e.err }

// statusMessage builds the error message of statusError.
func (r *registry) statusMessage(resp *http.Response, what string) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	resp.Body.Close()
	detail := errorDetail(resp.StatusCode, body)
	switch resp.StatusCode {
	case http.StatusNotFound:
		if hasErrorCode(body, "NAME_UNKNOWN") {
			return fmt.Errorf("repository %s not found: %s", r.ref.familiarName(), detail)
		}
		return fmt.Errorf("%s not found: %s", what, detail)
	case http.StatusTooManyRequests:
		if r.ref.Domain == defaultDomain {
			return fmt.Errorf("docker.io: pull rate limit reached (HTTP 429 Too Many Requests): %s; "+
				"Docker Hub limits anonymous pulls per IP address, wait and try again later", detail)
		}
		return fmt.Errorf("registry %s: too many requests (HTTP 429), try again later: %s", r.ref.Domain, detail)
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("pull access denied for %s, repository does not exist or may require authentication: %s",
			r.ref.familiarName(), detail)
	}
	return fmt.Errorf("registry %s: %s: HTTP %d: %s", r.ref.Domain, what, resp.StatusCode, detail)
}

// registryErrors is the error body of the distribution API.
type registryErrors struct {
	Errors []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

// errorDetail describes an error body: the registry's JSON errors
// ("manifest unknown: ..."), else the start of the body, else the status text.
func errorDetail(status int, body []byte) string {
	var re registryErrors
	if json.Unmarshal(body, &re) == nil && len(re.Errors) > 0 {
		parts := make([]string, 0, len(re.Errors))
		for _, e := range re.Errors {
			code := strings.ToLower(strings.ReplaceAll(e.Code, "_", " "))
			switch {
			case e.Message == "":
				parts = append(parts, code)
			case code == "" || strings.HasPrefix(strings.ToLower(e.Message), code):
				parts = append(parts, e.Message)
			default:
				parts = append(parts, code+": "+e.Message)
			}
		}
		return strings.Join(parts, "; ")
	}
	if s := strings.TrimSpace(string(body)); s != "" && !strings.HasPrefix(s, "<") {
		if len(s) > 200 {
			s = s[:200] + "..."
		}
		return s
	}
	if text := http.StatusText(status); text != "" {
		return strings.ToLower(text)
	}
	return fmt.Sprintf("HTTP %d", status)
}

func hasErrorCode(body []byte, code string) bool {
	var re registryErrors
	if json.Unmarshal(body, &re) != nil {
		return false
	}
	for _, e := range re.Errors {
		if e.Code == code {
			return true
		}
	}
	return false
}

// readLimited reads all of rd, failing beyond max bytes.
func readLimited(rd io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(rd, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return b, nil
}

// drain discards a little of an unwanted body so the connection can be
// reused, then closes it.
func drain(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBody))
	resp.Body.Close()
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// errDigestMismatch is wrapped by every digest verification failure.
var errDigestMismatch = errors.New("digest mismatch")
