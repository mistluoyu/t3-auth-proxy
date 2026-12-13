package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mistluoyu/t3-auth-proxy/internal/config"
	"github.com/mistluoyu/t3-auth-proxy/internal/netaddr"
	"github.com/mistluoyu/t3-auth-proxy/internal/proxy"
)

func main() {
	configPath := flag.String("config", "config.toml", "path to proxy configuration")
	flag.Parse()
	f, err := os.Open(*configPath)
	if err != nil {
		log.Fatal("cannot open proxy configuration")
	}
	cfg, err := config.Read(f)
	f.Close()
	if err != nil {
		log.Fatal(err) // Only fixed messages and line numbers from config.Read.
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen(netaddr.ListenNetwork(cfg.Bind), cfg.Bind)
	if err != nil {
		log.Fatal("cannot open proxy listener")
	}
	defer listener.Close()
	server := proxy.NewServer(ctx, cfg)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatal("proxy listener stopped unexpectedly")
		}
	}
}
