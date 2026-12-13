package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const unauth = `{"authenticated":false,"auth":{"policy":"loopback-browser","bootstrapMethods":["one-time-token"],"sessionMethods":["browser-session-cookie","bearer-access-token","dpop-access-token"],"sessionCookieName":"t3_session_test"}}`
const testSecret = "never-log-this-fixture"

func newTestProxy(t *testing.T, handler http.HandlerFunc, issue issuer, logger *log.Logger) http.Handler {
	t.Helper()
	back := httptest.NewServer(handler)
	t.Cleanup(back.Close)
	u, err := url.Parse(back.URL)
	if err != nil {
		t.Fatal(err)
	}
	return newProxy(u, issue, logger)
}

func browserReq(scheme, p string) *http.Request {
	r := httptest.NewRequest("GET", p, nil)
	r.Host = "t3.example.test"
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Referer", scheme+"://"+r.Host+"/projects")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Dest", "empty")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	if scheme == "https" {
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	return r
}

func jsonReply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func TestNativePairingAndAuthenticatedPassThrough(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			var calls, posts atomic.Int32
			expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
			active := fmt.Sprintf(`{"authenticated":true,"sessionMethod":"browser-session-cookie","sessionId":"session-a","expiresAt":%q,"auth":{"sessionCookieName":"t3_session_test"},"someDetail":"unchanged"}`, expires.Format(time.RFC3339))
			cookie := (&http.Cookie{Name: "t3_session_test", Value: testSecret, Path: "/", HttpOnly: true, Secure: scheme == "https", SameSite: http.SameSiteLaxMode, Expires: expires}).String()
			p := newTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Host != "t3.example.test" || r.Header.Get("X-Forwarded-Proto") != scheme || r.Header.Values("Forwarded") != nil {
					t.Error("unexpected upstream forwarding headers")
				}
				switch r.URL.Path {
				case exchangePath:
					posts.Add(1)
					body, _ := io.ReadAll(r.Body)
					if string(body) != `{"credential":"fixture-code"}` || r.Method != "POST" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
						t.Error("unexpected native exchange")
					}
					w.Header().Add("Set-Cookie", cookie)
					jsonReply(w, 200, active)
				case sessionPath:
					if c, _ := r.Cookie("t3_session_test"); c != nil && c.Value == testSecret {
						w.Header().Set("X-Native", "authenticated")
						jsonReply(w, 200, active)
					} else {
						jsonReply(w, 200, unauth)
					}
				}
			}, func(_ context.Context, origin string) (string, error) {
				calls.Add(1)
				if origin != scheme+"://t3.example.test" {
					t.Error("unexpected origin")
				}
				return "fixture-code", nil
			}, quietLogger())
			first := browserReq(scheme, sessionPath)
			first.Header.Set("Forwarded", "host=elsewhere.invalid;proto=ftp")
			first.Header.Set("X-Forwarded-Host", "elsewhere.invalid")
			w := httptest.NewRecorder()
			p.ServeHTTP(w, first)
			if w.Code != 200 || w.Body.String() != active || w.Header().Get("Set-Cookie") != cookie ||
				w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Native") != "authenticated" {
				t.Fatalf("native state/cookie not returned (status %d, auth %v, cookie %v)", w.Code, w.Body.String() == active, w.Header().Get("Set-Cookie") == cookie)
			}
			r := browserReq(scheme, sessionPath)
			r.AddCookie(&http.Cookie{Name: "t3_session_test", Value: testSecret})
			w = httptest.NewRecorder()
			p.ServeHTTP(w, r)
			if w.Body.String() != active || w.Header().Get("Cache-Control") != "" || w.Header().Get("Set-Cookie") != "" || calls.Load() != 1 || posts.Load() != 1 {
				t.Fatal("authenticated request was not passed through")
			}
		})
	}
}

func TestNonPrimaryFlowsStayNative(t *testing.T) {
	cases := []struct {
		name, method, target string
		change               func(*http.Request)
		status               int
	}{
		{"expired Bearer", "GET", sessionPath, func(r *http.Request) { r.Header.Set("Authorization", "Bearer expired") }, 200},
		{"DPoP authorization", "GET", sessionPath, func(r *http.Request) { r.Header.Set("Authorization", "DPoP expired"); r.Header.Set("DPoP", "proof") }, 200},
		{"DPoP proof without authorization", "GET", sessionPath, func(r *http.Request) { r.Header.Set("DPoP", "proof") }, 200},
		{"empty Authorization", "GET", sessionPath, func(r *http.Request) { r.Header.Set("Authorization", "") }, 200},
		{"same-site environment", "GET", sessionPath, func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Site", "same-site")
			r.Header.Set("Referer", "http://other.example.test/")
		}, 200},
		{"cross-origin Referrer", "GET", sessionPath, func(r *http.Request) { r.Header.Set("Referer", "http://other.example.test/") }, 200},
		{"cross-origin Origin", "GET", sessionPath, func(r *http.Request) { r.Header.Set("Origin", "http://other.example.test") }, 200},
		{"missing fetch metadata", "GET", sessionPath, func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }, 200},
		{"missing referer", "GET", sessionPath, func(r *http.Request) { r.Header.Del("Referer") }, 200},
		{"direct API navigation", "GET", sessionPath, func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
		}, 200},
		{"explicit pair page", "GET", sessionPath, func(r *http.Request) { r.Header.Set("Referer", "http://t3.example.test/pair/") }, 200},
		{"encoded pair page", "GET", sessionPath, func(r *http.Request) { r.Header.Set("Referer", "http://t3.example.test/%70air") }, 200},
		{"explicit pair query", "GET", sessionPath, func(r *http.Request) { r.Header.Set("Referer", "http://t3.example.test/?token=manual") }, 200},
		{"unexpected query", "GET", sessionPath + "?x=1", nil, 200},
		{"actual pair route", "GET", "/pair", nil, 200},
		{"manual pairing error", "POST", exchangePath, nil, 401},
		{"remote exchange error", "POST", "/oauth/token", func(r *http.Request) { r.Header.Set("DPoP", "proof") }, 401},
		{"websocket ticket error", "POST", "/api/auth/websocket-ticket", nil, 401},
		{"peer link", "POST", "/api/peer-link/client-pairing", func(r *http.Request) { r.Header.Set("Authorization", "Bearer peer") }, 403},
		{"MCP", "POST", "/mcp", nil, 401},
		{"other API", "GET", "/api/data", nil, 401},
		{"preflight", "OPTIONS", sessionPath, nil, 403},
		{"state 401", "GET", sessionPath, nil, 401},
		{"state 403", "GET", sessionPath, nil, 403},
		{"state 502", "GET", sessionPath, nil, 502},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := browserReq("http", tc.target)
			r.Method = tc.method
			if tc.change != nil {
				tc.change(r)
			}
			p := newTestProxy(t, func(w http.ResponseWriter, upstream *http.Request) {
				if upstream.Method != tc.method || upstream.URL.RequestURI() != tc.target ||
					upstream.Header.Get("Authorization") != r.Header.Get("Authorization") || upstream.Header.Get("DPoP") != r.Header.Get("DPoP") {
					t.Error("native request modified")
				}
				w.Header().Set("WWW-Authenticate", "native challenge")
				jsonReply(w, tc.status, unauth)
			}, func(context.Context, string) (string, error) {
				t.Error("non-primary request attempted a pairing")
				return "", errPair
			}, quietLogger())
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			if w.Code != tc.status || w.Body.String() != unauth || w.Header().Get("Set-Cookie") != "" || w.Header().Get("WWW-Authenticate") != "native challenge" {
				t.Fatal("native response modified")
			}
		})
	}
}

func TestFailureTimeoutRedirectAndLogRedaction(t *testing.T) {
	for _, failure := range []string{"issuer", "timeout", "redirect", "invalid-cookie", "verification"} {
		t.Run(failure, func(t *testing.T) {
			var logs bytes.Buffer
			var redirected atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
			defer other.Close()
			p := newTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == sessionPath {
					jsonReply(w, 200, unauth)
					return
				}
				if failure == "redirect" {
					http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
					return
				}
				c := &http.Cookie{Name: "t3_session_test", Value: testSecret, Path: "/", HttpOnly: failure != "invalid-cookie", SameSite: http.SameSiteLaxMode, Expires: time.Now().Add(time.Minute)}
				http.SetCookie(w, c)
				jsonReply(w, 200, fmt.Sprintf(`{"authenticated":true,"sessionMethod":"browser-session-cookie","expiresAt":%q}`, c.Expires.Format(time.RFC3339Nano)))
			}, func(ctx context.Context, _ string) (string, error) {
				switch failure {
				case "issuer":
					return "", errors.New(testSecret)
				case "timeout":
					<-ctx.Done()
					return "", ctx.Err()
				}
				return testSecret, nil
			}, log.New(&logs, "", 0))
			r := browserReq("http", sessionPath)
			if failure == "timeout" {
				ctx, cancel := context.WithTimeout(r.Context(), 200*time.Millisecond)
				defer cancel()
				r = r.WithContext(ctx)
			}
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			if w.Code != 200 || w.Body.String() != unauth || w.Header().Get("Set-Cookie") != "" || redirected.Load() != 0 || strings.Contains(logs.String(), testSecret) {
				t.Fatal("failure did not safely fall back")
			}
		})
	}
}

func TestConcurrencyAndCooldown(t *testing.T) {
	var calls atomic.Int32
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	p := newTestProxy(t, func(w http.ResponseWriter, _ *http.Request) { jsonReply(w, 200, unauth) }, func(ctx context.Context, _ string) (string, error) {
		calls.Add(1)
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return "", errPair
	}, quietLogger())
	go func() { defer close(done); p.ServeHTTP(httptest.NewRecorder(), browserReq("http", sessionPath)) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("initial request did not enter issuer")
	}
	for i := 0; i < 4; i++ {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, browserReq("http", sessionPath))
		if w.Body.String() != unauth {
			t.Error("parallel request did not fall back")
		}
	}
	close(release)
	<-done
	p.ServeHTTP(httptest.NewRecorder(), browserReq("http", sessionPath))
	if calls.Load() != 1 {
		t.Fatal("concurrency/cooldown failed")
	}
}

func TestUntrustedHostAndForwardedProtocol(t *testing.T) {
	p := newTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") != "http" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-Host") != r.Host {
			t.Error("caller controlled forwarding information")
		}
		jsonReply(w, 200, unauth)
	}, func(context.Context, string) (string, error) { t.Error("unexpected pairing"); return "", errPair }, quietLogger())
	for _, host := range []string{"-flag", "localhost@evil.test", "evil.test/a", "localhost:65536", "localhost:0", "evil.test\\another", "[fe80::1%lo]", "t3.test,evil.test"} {
		r := browserReq("http", sessionPath)
		r.Host = host
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Errorf("unsafe host accepted: %q", host)
		}
	}
	r := httptest.NewRequest("GET", "http://elsewhere.invalid/api/auth/session", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatal("absolute request target accepted")
	}
	r = browserReq("https", sessionPath)
	r.RemoteAddr = "192.0.2.9:4567"
	r.Header.Set("Forwarded", "proto=https;host=elsewhere.invalid")
	w = httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != unauth {
		t.Fatal("non-loopback forwarded scheme was trusted")
	}
}

func TestStreamingAndUpload(t *testing.T) {
	wait := make(chan struct{})
	defer close(wait)
	done := make(chan struct{})
	p := newTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/upload" {
			b, err := io.ReadAll(r.Body)
			if err != nil || len(b) != 1<<20 || b[0] != 'a' {
				t.Error("upload data lost")
			}
			w.Header().Set("X-Custom", "native")
			w.WriteHeader(201)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: streamed\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-wait:
		case <-r.Context().Done():
		}
	}, func(context.Context, string) (string, error) {
		t.Error("pairing on streaming request")
		return "", errPair
	}, quietLogger())
	front := httptest.NewServer(p)
	defer front.Close()
	client := front.Client()
	client.Timeout = 3 * time.Second
	res, err := client.Post(front.URL+"/upload", "application/octet-stream", strings.NewReader(strings.Repeat("a", 1<<20)))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 201 || res.Header.Get("X-Custom") != "native" {
		t.Fatal("upload not transparent")
	}
	go func() {
		defer close(done)
		res, err := client.Get(front.URL + "/sse")
		if err != nil {
			t.Error(err)
			return
		}
		defer res.Body.Close()
		line, err := bufio.NewReader(res.Body).ReadString('\n')
		if err != nil || line != "data: streamed\n" {
			t.Error("SSE not streamed")
		}
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("SSE did not flush")
	}
}

func TestWebSocketUpgrade(t *testing.T) {
	p := newTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			t.Error("upgrade header lost")
		}
		conn, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(b, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		b.Flush()
		frame := make([]byte, 8)
		if _, err := io.ReadFull(b, frame); err != nil || !bytes.Equal(frame, []byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2}) {
			t.Error("client frame lost")
			return
		}
		conn.Write([]byte{0x81, 0x02, 'o', 'k'})
	}, func(context.Context, string) (string, error) { t.Error("pairing on WebSocket"); return "", errPair }, quietLogger())
	front := httptest.NewServer(p)
	defer front.Close()
	conn, err := net.DialTimeout("tcp", front.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	nonce := base64.StdEncoding.EncodeToString([]byte("the sample nonce"))
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: t3.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", nonce)
	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil || res.StatusCode != 101 {
		t.Fatalf("upgrade failed: %v", err)
	}
	conn.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	frame := make([]byte, 4)
	if _, err := io.ReadFull(reader, frame); err != nil || !bytes.Equal(frame, []byte{0x81, 0x02, 'o', 'k'}) {
		t.Fatal("server frame lost")
	}
}

func TestUnexpectedSessionResponses(t *testing.T) {
	for name, body := range map[string]string{"large": strings.Repeat("z", maxAuthBody+3), "invalid-json": "[", "no-explicit-false": `{"auth":{}}`, "wrong-policy": strings.Replace(unauth, "loopback-browser", "desktop-managed-local", 1), "trailing-data": unauth + "null"} {
		t.Run(name, func(t *testing.T) {
			p := newTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.(http.Flusher).Flush()
				io.WriteString(w, body)
			}, func(context.Context, string) (string, error) {
				t.Error("unexpected response triggered pairing")
				return "", errPair
			}, quietLogger())
			w := httptest.NewRecorder()
			p.ServeHTTP(w, browserReq("http", sessionPath))
			if w.Code != 200 || body != w.Body.String() {
				t.Fatal("native response bytes lost")
			}
		})
	}
}
