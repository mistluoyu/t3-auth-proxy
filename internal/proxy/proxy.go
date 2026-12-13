// Package proxy forwards requests to T3 and handles native browser pairing.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/mistluoyu/t3-auth-proxy/internal/config"
	"github.com/mistluoyu/t3-auth-proxy/internal/netaddr"
)

const (
	sessionPath  = "/api/auth/session"
	exchangePath = "/api/auth/browser-session"
	maxAuthBody  = 32 << 10
)

type issuer func(context.Context, string) (string, error)

type autoPair struct {
	upstream *url.URL
	client   *http.Client
	issue    issuer
	log      *log.Logger
	timeout  time.Duration
	interval time.Duration
	mu       sync.Mutex
	busy     bool
	next     time.Time
}

type requestInfoKey struct{}

type requestInfo struct {
	scheme, host string
	auto         bool
}

func quietLogger() *log.Logger { return log.New(io.Discard, "", 0) }

// NewServer builds a reverse proxy using the local T3 CLI for pairing.
func NewServer(ctx context.Context, cfg config.Config) *http.Server {
	return &http.Server{
		Addr:              cfg.Bind,
		Handler:           newProxy(cfg.Upstream, cliIssuer, log.Default()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		// No read/write deadline on streaming or upgraded connections.
		ErrorLog:    quietLogger(),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
}

func newProxy(upstream *url.URL, issue issuer, logger *log.Logger) http.Handler {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil // Never use ambient HTTP_PROXY for this fixed route.
	p := &autoPair{
		upstream: upstream, issue: issue, log: logger,
		client:  &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		timeout: 6 * time.Second, interval: time.Second,
	}
	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			info := pr.In.Context().Value(requestInfoKey{}).(requestInfo)
			pr.SetURL(upstream)
			pr.Out.Host = info.host
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Forwarded-Proto", info.scheme)
			if info.auto {
				pr.Out.Header.Set("Accept-Encoding", "identity")
			}
		},
		ModifyResponse: p.modify,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
		ErrorLog: quietLogger(),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !netaddr.ValidAuthority(r.Host) || r.URL.IsAbs() || r.URL.Host != "" ||
			!strings.HasPrefix(r.RequestURI, "/") || r.Method == http.MethodConnect {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		info := requestInfo{scheme: requestScheme(r), host: r.Host}
		info.auto = isPrimaryBrowser(r, info)
		ctx := context.WithValue(r.Context(), requestInfoKey{}, info)
		if info.auto {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
		}
		rp.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	// A local gateway can pass the original scheme, not proof of authentication.
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip, _ := netip.ParseAddr(host)
	values := r.Header.Values("X-Forwarded-Proto")
	if ip.IsLoopback() && len(values) == 1 && values[0] == "https" {
		return "https"
	}
	return "http"
}

func (i requestInfo) origin() string { return i.scheme + "://" + i.host }

func sameOrigin(u *url.URL, i requestInfo) bool {
	if u == nil || u.User != nil || u.Scheme != i.scheme || !netaddr.ValidAuthority(u.Host) {
		return false
	}
	want := &url.URL{Host: i.host}
	port := func(u *url.URL) string {
		if u.Port() != "" {
			return u.Port()
		}
		if i.scheme == "https" {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(u.Hostname(), want.Hostname()) && port(u) == port(want)
}

func isPrimaryBrowser(r *http.Request, info requestInfo) bool {
	if r.Method != http.MethodGet || r.RequestURI != sessionPath || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return false
	}
	for _, key := range []string{"Authorization", "Proxy-Authorization", "DPoP", "Upgrade", "Range", "If-None-Match", "If-Modified-Since"} {
		if len(r.Header.Values(key)) != 0 {
			return false
		}
	}
	if r.Header.Get("Sec-Fetch-Site") != "same-origin" || r.Header.Get("Sec-Fetch-Dest") != "empty" {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "cors" && mode != "same-origin" {
		return false
	}
	referers := r.Header.Values("Referer")
	if len(referers) != 1 {
		return false
	}
	referer, err := url.Parse(referers[0])
	if err != nil || !sameOrigin(referer, info) || referer.Fragment != "" {
		return false
	}
	page := path.Clean(referer.Path)
	if page == "/pair" || strings.HasPrefix(page, "/pair/") || referer.Query().Has("token") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	origin, err := url.Parse(origins[0])
	return len(origins) == 1 && err == nil && sameOrigin(origin, info) &&
		origin.Path == "" && origin.RawQuery == "" && !origin.ForceQuery && origin.Fragment == ""
}

type authState struct {
	Authenticated *bool     `json:"authenticated"`
	SessionMethod string    `json:"sessionMethod"`
	SessionID     string    `json:"sessionId"`
	ExpiresAt     time.Time `json:"expiresAt"`
	Auth          struct {
		Policy    string   `json:"policy"`
		Bootstrap []string `json:"bootstrapMethods"`
		Sessions  []string `json:"sessionMethods"`
		Cookie    string   `json:"sessionCookieName"`
	} `json:"auth"`
}

func (a authState) paired() bool {
	return a.Authenticated != nil && *a.Authenticated && a.SessionMethod == "browser-session-cookie" && a.ExpiresAt.After(time.Now())
}

func contains(items []string, member string) bool {
	for _, item := range items {
		if item == member {
			return true
		}
	}
	return false
}

func (a authState) mayPair() bool {
	return a.Authenticated != nil && !*a.Authenticated && a.SessionMethod == "" && a.SessionID == "" && a.ExpiresAt.IsZero() &&
		(a.Auth.Policy == "loopback-browser" || a.Auth.Policy == "remote-reachable") &&
		contains(a.Auth.Bootstrap, "one-time-token") && contains(a.Auth.Sessions, "browser-session-cookie") &&
		strings.HasPrefix(a.Auth.Cookie, "t3_session_")
}

func isAuthJSON(res *http.Response) bool {
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	encoding := res.Header.Get("Content-Encoding")
	return res.StatusCode == http.StatusOK && media == "application/json" &&
		(encoding == "" || encoding == "identity") && res.ContentLength <= maxAuthBody
}

type replayBody struct {
	io.Reader
	io.Closer
}

func (p *autoPair) modify(res *http.Response) error {
	info, ok := res.Request.Context().Value(requestInfoKey{}).(requestInfo)
	if !ok || !info.auto || !isAuthJSON(res) {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAuthBody+1))
	// Preserve the outgoing response byte-for-byte on every fallback, even if the
	// body exceeds the bound. ReverseProxy will still close its original stream.
	res.Body = replayBody{io.MultiReader(bytes.NewReader(body), res.Body), res.Body}
	var state authState
	if err != nil || len(body) > maxAuthBody || json.Unmarshal(body, &state) != nil || !state.mayPair() {
		return nil
	}
	res.Header.Set("Cache-Control", "no-store")
	if !p.acquire() {
		return nil
	}
	defer p.release()
	ctx, cancel := context.WithTimeout(res.Request.Context(), p.timeout)
	defer cancel()
	if ctx.Err() != nil {
		return nil
	}
	issued, err := p.pair(ctx, info, state.Auth.Cookie, res.Request.UserAgent())
	if err != nil {
		p.log.Print("automatic browser pairing failed; keeping native authentication")
		return nil
	}
	res.Body.Close()
	res.Body = io.NopCloser(bytes.NewReader(issued.body))
	res.ContentLength = int64(len(issued.body))
	res.TransferEncoding = nil
	res.Trailer = nil
	res.Header = issued.header
	res.Header.Del("Content-Length")
	res.Header.Del("Trailer")
	res.Header.Set("Cache-Control", "no-store")
	res.Header.Set("Pragma", "no-cache")
	res.Header.Add("Set-Cookie", issued.cookie)
	return nil
}

func (p *autoPair) acquire() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy || time.Now().Before(p.next) {
		return false
	}
	p.busy = true
	p.next = time.Now().Add(p.interval)
	return true
}

func (p *autoPair) release() { p.mu.Lock(); p.busy = false; p.mu.Unlock() }

type pairResult struct {
	body   []byte
	header http.Header
	cookie string
}

var errPair = errors.New("native pairing failed")

func (p *autoPair) pair(ctx context.Context, info requestInfo, cookieName, userAgent string) (pairResult, error) {
	code, err := p.issue(ctx, info.origin())
	if err != nil {
		return pairResult{}, errPair
	}
	payload, _ := json.Marshal(struct {
		Credential string `json:"credential"`
	}{code})
	res, err := p.authRequest(ctx, info, http.MethodPost, exchangePath, payload, nil, userAgent)
	if err != nil {
		return pairResult{}, errPair
	}
	body, err := readAuthResponse(res)
	var created authState
	if err != nil || json.Unmarshal(body, &created) != nil || !created.paired() {
		return pairResult{}, errPair
	}
	var cookie *http.Cookie
	var raw string
	for _, value := range res.Header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(value)
		if err != nil || c.Name != cookieName || c.Value == "" || c.Domain != "" || c.Path != "/" ||
			!c.HttpOnly || c.Secure != (info.scheme == "https") || c.SameSite != http.SameSiteLaxMode ||
			!c.Expires.After(time.Now()) || c.MaxAge < 0 {
			continue
		}
		if cookie != nil {
			return pairResult{}, errPair
		}
		cookie, raw = c, value
	}
	if cookie == nil {
		return pairResult{}, errPair
	}
	res, err = p.authRequest(ctx, info, http.MethodGet, sessionPath, nil, cookie, userAgent)
	if err != nil {
		return pairResult{}, errPair
	}
	body, err = readAuthResponse(res)
	var checked authState
	if err != nil || json.Unmarshal(body, &checked) != nil || !checked.paired() ||
		checked.SessionID == "" || checked.Auth.Cookie != cookieName {
		return pairResult{}, errPair
	}
	return pairResult{body: body, header: res.Header.Clone(), cookie: raw}, nil
}

func (p *autoPair) authRequest(ctx context.Context, info requestInfo, method, endpoint string, body []byte, cookie *http.Cookie, userAgent string) (*http.Response, error) {
	u := *p.upstream
	u.Path = endpoint
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errPair
	}
	req.Host = info.host
	req.Header.Set("X-Forwarded-Host", info.host)
	req.Header.Set("X-Forwarded-Proto", info.scheme)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return p.client.Do(req)
}

func readAuthResponse(res *http.Response) ([]byte, error) {
	defer res.Body.Close()
	if !isAuthJSON(res) {
		return nil, errPair
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAuthBody+1))
	if err != nil || len(body) > maxAuthBody {
		return nil, errPair
	}
	return body, nil
}
