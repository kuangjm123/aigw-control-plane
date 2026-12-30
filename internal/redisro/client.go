// Package redisro provides a lightweight, zero-dependency read-only RESP2
// Redis client used by aigw-control-plane to inspect live rate-limit and quota
// counters for the effective-limits API, with graceful degradation when Redis
// is unconfigured or unreachable.
package redisro

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config configures the read-only Redis client.
type Config struct {
	Address          string
	DB               int
	Username         string
	Password         string
	TLSCAFile        string
	OperationTimeout time.Duration
}

// Reader is the read-only interface consumed by adminapi effective-limits.
type Reader interface {
	GetInt64(ctx context.Context, key string) (int64, bool, error)
	ZCardActive(ctx context.Context, key string, nowMs int64) (int64, error)
	Close() error
}

// Client implements Reader over RESP2 TCP/TLS.
type Client struct {
	addr     string
	db       int
	username string
	password string
	tlsCfg   *tls.Config
	timeout  time.Duration

	mu     sync.Mutex
	idle   []*connWrap
	closed bool
}

type connWrap struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
}

// NewClient constructs a read-only Redis client. Returns nil, nil when Address is empty.
func NewClient(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.Address) == "" {
		return nil, nil
	}
	var tlsCfg *tls.Config
	if cfg.TLSCAFile != "" {
		caBytes, err := os.ReadFile(cfg.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("redisro tls ca_file %q: %w", cfg.TLSCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("redisro tls ca_file %q: invalid PEM", cfg.TLSCAFile)
		}
		serverName := cfg.Address
		if host, _, err := net.SplitHostPort(cfg.Address); err == nil && host != "" {
			serverName = host
		}
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: serverName}
	}
	timeout := cfg.OperationTimeout
	if timeout <= 0 {
		timeout = 100 * time.Millisecond
	}
	return &Client{
		addr:     cfg.Address,
		db:       cfg.DB,
		username: cfg.Username,
		password: cfg.Password,
		tlsCfg:   tlsCfg,
		timeout:  timeout,
	}, nil
}

// Close closes idle connections.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	idle := c.idle
	c.idle = nil
	c.mu.Unlock()
	for _, cw := range idle {
		_ = cw.conn.Close()
	}
	return nil
}

// GetInt64 fetches an integer counter via GET (read-only).
func (c *Client) GetInt64(ctx context.Context, key string) (int64, bool, error) {
	if c == nil {
		return 0, false, errors.New("redisro: client is nil")
	}
	opCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	val, err := c.do(opCtx, "GET", key)
	if err != nil {
		return 0, false, err
	}
	if val == nil {
		return 0, false, nil
	}
	switch v := val.(type) {
	case int64:
		return v, true, nil
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			// Handle float TAT strings gracefully
			f, fErr := strconv.ParseFloat(v, 64)
			if fErr == nil {
				return int64(f), true, nil
			}
			return 0, false, err
		}
		return n, true, nil
	default:
		return 0, false, nil
	}
}

// ZCardActive returns the cardinality of a concurrency ZSET via ZCARD (read-only).
func (c *Client) ZCardActive(ctx context.Context, key string, _ int64) (int64, error) {
	if c == nil {
		return 0, errors.New("redisro: client is nil")
	}
	opCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	val, err := c.do(opCtx, "ZCARD", key)
	if err != nil {
		return 0, err
	}
	if n, ok := val.(int64); ok {
		return n, nil
	}
	return 0, nil
}

func (c *Client) do(ctx context.Context, args ...string) (any, error) {
	cw, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	reusable := false
	defer func() {
		if !reusable {
			_ = cw.conn.Close()
			return
		}
		_ = cw.conn.SetDeadline(time.Time{})
		c.release(cw)
	}()
	if deadline, ok := ctx.Deadline(); ok {
		_ = cw.conn.SetDeadline(deadline)
	}
	if err := writeCmd(cw.w, args...); err != nil {
		return nil, err
	}
	val, err := readVal(cw.r)
	if err != nil {
		return nil, err
	}
	reusable = true
	return val, nil
}

func (c *Client) acquire(ctx context.Context) (*connWrap, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("redisro: closed")
	}
	if n := len(c.idle); n > 0 {
		cw := c.idle[n-1]
		c.idle = c.idle[:n-1]
		c.mu.Unlock()
		return cw, nil
	}
	c.mu.Unlock()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, err
	}
	if c.tlsCfg != nil {
		tc := tls.Client(conn, c.tlsCfg.Clone())
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tc
	}
	cw := &connWrap{conn: conn, r: bufio.NewReader(conn), w: bufio.NewWriter(conn)}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if c.password != "" {
		authArgs := []string{"AUTH", c.password}
		if c.username != "" {
			authArgs = []string{"AUTH", c.username, c.password}
		}
		if err := writeCmd(cw.w, authArgs...); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if _, err := readVal(cw.r); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	if c.db > 0 {
		if err := writeCmd(cw.w, "SELECT", strconv.Itoa(c.db)); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if _, err := readVal(cw.r); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return cw, nil
}

func (c *Client) release(cw *connWrap) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || len(c.idle) >= 16 {
		_ = cw.conn.Close()
		return
	}
	c.idle = append(c.idle, cw)
}

func writeCmd(w *bufio.Writer, args ...string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return w.Flush()
}

func readVal(r *bufio.Reader) (any, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(line, "\r\n")
	if len(line) == 0 {
		return nil, errors.New("empty resp line")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, errors.New("redis: " + line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	default:
		return nil, fmt.Errorf("unexpected resp prefix %q", line[0])
	}
}
