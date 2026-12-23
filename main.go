// Command black-box-cases runs five small logging experiments based on public
// Go bug reports. Each runs three ways: info logging, debug logging, and
// flightrec. It counts log lines, and how many debug records of the failing
// requests reached the log.
//
// These are not the projects' own code, and they do not establish what caused
// the original bugs.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haawklabs/flightrec"
)

const inFlightAfter = 400 * time.Millisecond

type sink struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *sink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *sink) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// env is one way of logging. Info and debug get what a well-run service has: a
// request ID on every record and a completion line. flightrec writes its own.
type env struct {
	out    *sink
	log    *slog.Logger
	rec    *flightrec.Recorder
	failed map[string]bool // IDs of the requests that went wrong
	snap   string          // set when the log is read before the end
}

func newEnv(mode string, o options) *env {
	e := &env{out: &sink{}, failed: map[string]bool{}}
	level := slog.LevelInfo
	if mode == "debug" {
		level = slog.LevelDebug
	}
	var h slog.Handler = slog.NewJSONHandler(e.out, &slog.HandlerOptions{Level: level})
	if o.limitErrors {
		h = &limiter{Handler: h, max: 5, seen: map[string]int{}}
	}
	if mode == "flightrec" {
		e.rec = flightrec.New(flightrec.Options{
			Next:          h,
			PassLeveler:   slog.LevelWarn,
			BufferLeveler: slog.LevelDebug,
			InFlightAfter: o.inFlightAfter,
			FlushOnStatus: o.flushOnStatus,
		})
		h = e.rec
	}
	e.log = slog.New(h)
	return e
}

type options struct {
	inFlightAfter time.Duration
	flushOnStatus func(flightrec.ScopeMeta, int) bool
	limitErrors   bool
}

type handler func(w http.ResponseWriter, r *http.Request, log *slog.Logger)

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

func (e *env) serve(h handler) *httptest.Server {
	var hh http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := e.log.With("req", r.Header.Get("X-Request-Id"))
		if e.rec != nil {
			h(w, r, l)
			return
		}
		sw := &statusWriter{w, 200}
		h(sw, r, l)
		l.InfoContext(r.Context(), "request completed", "path", r.URL.Path, "status", sw.status)
	})
	if e.rec != nil {
		hh = flightrec.HTTPMiddleware(e.rec)(hh)
	}
	return httptest.NewServer(hh)
}

func get(url, id string, want int) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	check(err)
	req.Header.Set("X-Request-Id", id)
	r, err := http.DefaultClient.Do(req)
	check(err)
	_, _ = io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode != want {
		log.Fatalf("%s: status %d, want %d", url, r.StatusCode, want)
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// Case 2, after uswitch/kiam#398: a proxy returns a rare 502 because one
// upstream call runs into its deadline.
func rare502(e *env) {
	var n atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 700 {
			<-r.Context().Done()
		}
	}))
	defer up.Close()
	s := e.serve(func(w http.ResponseWriter, r *http.Request, l *slog.Logger) {
		ctx, cancel := context.WithTimeout(r.Context(), 250*time.Millisecond)
		defer cancel()
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) {
				l.DebugContext(r.Context(), "got upstream connection", "reused", i.Reused)
			},
			WroteRequest: func(i httptrace.WroteRequestInfo) {
				if i.Err != nil {
					l.DebugContext(r.Context(), "upstream write failed", "err", i.Err)
					return
				}
				l.DebugContext(r.Context(), "request sent upstream")
			},
			GotFirstResponseByte: func() {
				l.DebugContext(r.Context(), "upstream started to answer")
			},
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, up.URL, nil)
		check(err)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			l.ErrorContext(r.Context(), "proxy error", "err", err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp.Body.Close()
	})
	defer s.Close()
	for i := 1; i <= 1000; i++ {
		id, want := fmt.Sprint("r", i), 200
		if i == 700 {
			want = http.StatusBadGateway
			e.failed[id] = true
		}
		get(s.URL+"/latest/api/token", id, want)
	}
}

// Case 3, after caddyserver/caddy#4618: one request waits forever and no error
// is logged. The log is read while it is still waiting.
func hang(e *env) {
	release, waiting := make(chan struct{}), make(chan struct{})
	s := e.serve(func(w http.ResponseWriter, r *http.Request, l *slog.Logger) {
		ctx := r.Context()
		l.DebugContext(ctx, "matched route", "handler", "php_fastcgi")
		l.DebugContext(ctx, "connected to backend", "worker", 3)
		l.DebugContext(ctx, "waiting for response", "read_timeout", "none")
		if r.URL.Path == "/stuck.php" {
			close(waiting)
			<-release
		}
	})
	e.failed["r14"] = true
	var stuck sync.WaitGroup
	stuck.Go(func() { get(s.URL+"/stuck.php", "r14", 200) })
	<-waiting
	var rest sync.WaitGroup
	for i := 1; i <= 20; i++ {
		if i != 14 {
			rest.Go(func() { get(s.URL+"/hello.php", fmt.Sprint("r", i), 200) })
		}
	}
	rest.Wait()
	time.Sleep(2 * inFlightAfter)
	e.snap = e.out.text()
	close(release)
	stuck.Wait()
	s.Close()
}

// Case 4, after traefik/traefik#1244: one background renewal finds an empty
// stored certificate. The error is the one crypto/tls really returns.
func renewal(e *env) {
	cert, key := newCert()
	for i := 1; i <= 60; i++ {
		id := fmt.Sprint("job", i)
		l := e.log.With("req", id)
		ctx := context.Background()
		end := func() { l.InfoContext(ctx, "job completed") }
		if e.rec != nil {
			var sc *flightrec.Scope
			ctx, sc = flightrec.StartScope(ctx, e.rec, flightrec.ScopeMeta{TraceID: id, Method: "JOB", Path: "renew-certificate"})
			end = func() { sc.End(ctx, 0) }
		}
		stored := cert
		if i == 42 {
			stored = nil
			e.failed[id] = true
		}
		l.DebugContext(ctx, "renewing", "domain", fmt.Sprintf("site%d.example", i))
		l.DebugContext(ctx, "read stored certificate", "bytes", len(stored))
		if _, err := tls.X509KeyPair(stored, key); err != nil {
			l.ErrorContext(ctx, "error renewing certificate", "err", err)
		} else {
			l.DebugContext(ctx, "certificate parsed")
		}
		end()
	}
}

func newCert() (cert, key []byte) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	check(err)
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	check(err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

// Case 1, after traefik/traefik#7622: an instance with no routes answers 404
// for pages that exist. Scanners also cause 404s, and those are correct.
func wrong404(e *env) {
	loaded := map[string]bool{"/shop/shoes": true}
	for i := 50; i <= 500; i += 50 {
		e.failed[fmt.Sprint("r", i)] = true
	}
	s := e.serve(func(w http.ResponseWriter, r *http.Request, l *slog.Logger) {
		routes := loaded
		if e.failed[r.Header.Get("X-Request-Id")] {
			routes = nil
		}
		l.DebugContext(r.Context(), "looking up route", "routes_loaded", len(routes))
		if !routes[r.URL.Path] {
			l.DebugContext(r.Context(), "no route matched")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	defer s.Close()
	for i := 1; i <= 500; i++ {
		id, want := fmt.Sprint("r", i), 200
		if e.failed[id] {
			want = 404
		}
		get(s.URL+"/shop/shoes", id, want)
	}
	for i := 1; i <= 40; i++ {
		get(s.URL+"/wp-login.php", fmt.Sprint("bot", i), 404)
	}
}

func shop404(m flightrec.ScopeMeta, status int) bool {
	return status == http.StatusNotFound && strings.HasPrefix(m.Path, "/shop/")
}

// Case 5, after traefik/traefik#8904: a loop logs one error as fast as it can.
func flood(inScope bool) func(*env) {
	return func(e *env) {
		ctx := context.Background()
		if inScope && e.rec != nil {
			var sc *flightrec.Scope
			ctx, sc = flightrec.StartScope(ctx, e.rec, flightrec.ScopeMeta{TraceID: "accept-loop"})
			defer sc.End(ctx, 0)
		}
		for range 10000 {
			e.log.ErrorContext(ctx, "accept tcp [::]:80: accept4: too many open files")
		}
	}
}

// limiter keeps the first max errors with the same message and drops the rest.
// It is for this test only: a production one must reset periodically and
// report how many it dropped.
type limiter struct {
	slog.Handler
	max  int
	mu   sync.Mutex
	seen map[string]int
}

func (l *limiter) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelError {
		l.mu.Lock()
		l.seen[r.Message]++
		drop := l.seen[r.Message] > l.max
		l.mu.Unlock()
		if drop {
			return nil
		}
	}
	return l.Handler.Handle(ctx, r)
}

func main() {
	show := flag.Bool("v", false, "print up to six of the lines flightrec wrote, without the completion lines of healthy requests")
	flag.Parse()
	cases := []struct {
		name string
		run  func(*env)
		opts options
	}{
		{"1  wrong 404, defaults", wrong404, options{}},
		{"1b wrong 404, FlushOnStatus", wrong404, options{flushOnStatus: shop404}},
		{"2  rare 502", rare502, options{}},
		{"3  hang, defaults", hang, options{}},
		{"3b hang, InFlightAfter", hang, options{inFlightAfter: inFlightAfter}},
		{"4  failed job", renewal, options{}},
		{"5  error flood", flood(false), options{}},
		{"5b error flood in a scope", flood(true), options{}},
		{"5c error flood, capped", flood(false), options{limitErrors: true}},
	}
	fmt.Printf("%-30s %-10s %7s  %s\n", "case", "logging", "lines", "debug records of failing requests")
	for _, c := range cases {
		for _, mode := range []string{"info", "debug", "flightrec"} {
			e := newEnv(mode, c.opts)
			c.run(e)
			out := e.snap
			if out == "" && !strings.HasPrefix(c.name, "3") {
				out = e.out.text()
			}
			lines, kept := 0, 0
			var printed []string
			for l := range strings.Lines(out) {
				lines++
				var v map[string]any
				check(json.Unmarshal([]byte(l), &v))
				id, _ := v["req"].(string)
				if e.failed[id] && v["level"] == "DEBUG" {
					kept++
				}
				status, _ := v["status"].(float64)
				if (v["msg"] != "request completed" || status >= 400) && len(printed) < 6 {
					delete(v, "time")
					delete(v, "flightrec.trace_id")
					b, _ := json.Marshal(v)
					printed = append(printed, "    "+string(b))
				}
			}
			fmt.Printf("%-30s %-10s %7d  %d\n", c.name, mode, lines, kept)
			if *show && mode == "flightrec" && len(e.failed) > 0 {
				fmt.Println(strings.Join(printed, "\n"))
			}
		}
	}
}
