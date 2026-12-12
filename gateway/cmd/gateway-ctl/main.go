package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// version can be overridden at build time via -ldflags "-X main.version=...".
var version = "0.2.0"

func main() {
	showVersion := flag.Bool("version", false, "print gateway-ctl version and exit")
	runHealthcheck := flag.Bool("healthcheck", false, "probe local /v1/healthz over UDS or HTTP and exit 0/1")
	flag.Parse()

	if *showVersion {
		fmt.Printf("gateway-ctl %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		os.Exit(0)
	}

	cfg := LoadConfig()
	if *runHealthcheck {
		os.Exit(executeHealthcheck(cfg))
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "gateway-ctl startup error: %v\n", err)
		os.Exit(1)
	}

	logs := NewLogBuffer(defaultLogRingCapacity, cfg.Tokens()...)
	dataplane := NewDataplaneHook(cfg.DataplaneScript, logs)
	dataplane.NetworkMode = cfg.NetworkMode
	sup := NewSupervisor(cfg, logs, dataplane)

	initCtx, initCancel := context.WithTimeout(context.Background(), 20*time.Second)
	if err := sup.Initialize(initCtx); err != nil {
		initCancel()
		fmt.Fprintf(os.Stderr, "gateway-ctl initialization error: %v\n", err)
		os.Exit(1)
	}
	initCancel()

	// Apply optional dataplane hook before launching sing-box (M2 wires policygate-dataplane.sh).
	dpCtx, dpCancel := context.WithTimeout(context.Background(), 20*time.Second)
	if err := dataplane.Run(dpCtx, "apply"); err != nil {
		dpCancel()
		fmt.Fprintf(os.Stderr, "gateway-ctl dataplane apply error: %v\n", err)
		os.Exit(1)
	}
	dpCancel()

	if err := sup.Start(); err != nil {
		_ = dataplane.Run(context.Background(), "clear")
		fmt.Fprintf(os.Stderr, "gateway-ctl failed to start sing-box: %v\n", err)
		os.Exit(1)
	}

	// In TUN fallback mode, sing-box creates the TUN interface asynchronously after startup;
	// re-apply the idempotent dataplane script briefly once the interface appears so the
	// policy route in table 101 binds to it automatically.
	if cfg.NetworkMode == "side_router" && cfg.ProxyEngine == "tun" {
		go func(iface string) {
			deadline := time.Now().Add(8 * time.Second)
			for time.Now().Before(deadline) {
				if probeTunInterfaceUp(iface) {
					rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
					_ = dataplane.Run(rctx, "apply")
					rcancel()
					return
				}
				time.Sleep(250 * time.Millisecond)
			}
		}(cfg.TunIface)
	}

	srv := NewServer(cfg, sup, logs, dataplane, version)

	var httpServers []*http.Server
	errCh := make(chan error, 2)

	if cfg.SocketPath != "" {
		udsLn, err := listenUnixSocket(cfg.SocketPath)
		if err != nil {
			sup.Shutdown(context.Background())
			fmt.Fprintf(os.Stderr, "gateway-ctl UDS listen error (%s): %v\n", cfg.SocketPath, err)
			os.Exit(1)
		}
		udsSrv := &http.Server{
			Handler:           srv.Handler(transportUDS),
			ReadHeaderTimeout: 10 * time.Second,
		}
		httpServers = append(httpServers, udsSrv)
		logs.Append("agent", "info", fmt.Sprintf("listening on unix://%s", cfg.SocketPath))
		go func() {
			if err := udsSrv.Serve(udsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("UDS server: %w", err)
			}
		}()
	}

	if cfg.HTTPListen != "" {
		tcpLn, err := net.Listen("tcp", cfg.HTTPListen)
		if err != nil {
			cleanupListeners(httpServers, cfg.SocketPath)
			sup.Shutdown(context.Background())
			fmt.Fprintf(os.Stderr, "gateway-ctl HTTP listen error (%s): %v\n", cfg.HTTPListen, err)
			os.Exit(1)
		}
		tcpSrv := &http.Server{
			Handler:           srv.Handler(transportHTTP),
			ReadHeaderTimeout: 10 * time.Second,
		}
		httpServers = append(httpServers, tcpSrv)
		logs.Append("agent", "info", fmt.Sprintf("listening on http://%s", cfg.HTTPListen))
		go func() {
			if err := tcpSrv.Serve(tcpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("HTTP server: %w", err)
			}
		}()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	select {
	case sig := <-sigCh:
		logs.Append("agent", "info", fmt.Sprintf("received signal %s; shutting down gracefully", sig))
	case srvErr := <-errCh:
		logs.Append("agent", "error", fmt.Sprintf("control server error: %v", srvErr))
		fmt.Fprintf(os.Stderr, "gateway-ctl control server error: %v\n", srvErr)
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer shutdownCancel()

	// Stop accepting new HTTP/UDS requests first, then stop sing-box and clear dataplane.
	for _, hs := range httpServers {
		_ = hs.Shutdown(shutdownCtx)
	}
	sup.Shutdown(shutdownCtx)
	if cfg.SocketPath != "" {
		_ = os.Remove(cfg.SocketPath)
	}
	os.Exit(0)
}

func listenUnixSocket(socketPath string) (net.Listener, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create socket directory %s: %w", dir, err)
	}
	// Clean stale socket file from previous abnormal termination.
	if st, err := os.Lstat(socketPath); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket file at %s", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, fmt.Errorf("remove stale socket %s: %w", socketPath, err)
		}
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod socket %s: %w", socketPath, err)
	}
	return ln, nil
}

func cleanupListeners(servers []*http.Server, socketPath string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, hs := range servers {
		_ = hs.Shutdown(ctx)
	}
	if socketPath != "" {
		_ = os.Remove(socketPath)
	}
}

func executeHealthcheck(cfg Config) int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var client *http.Client
	var url string

	if cfg.SocketPath != "" {
		client = &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", cfg.SocketPath)
				},
			},
		}
		url = "http://gateway-ctl.local/v1/healthz"
	} else if cfg.HTTPListen != "" {
		client = &http.Client{Timeout: 3 * time.Second}
		host, port, err := net.SplitHostPort(cfg.HTTPListen)
		if err != nil {
			return 1
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		url = "http://" + net.JoinHostPort(host, port) + "/v1/healthz"
	} else {
		return 1
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 1
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 1
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	return 1
}
