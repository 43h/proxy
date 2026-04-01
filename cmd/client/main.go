package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/user/proxy/internal/config"
	applog "github.com/user/proxy/internal/log"
	"github.com/user/proxy/internal/socks5"
	"github.com/user/proxy/internal/vless"
)

func main() {
	configPath := flag.String("config", "configs/client.yaml", "path to client config file")
	flag.Parse()

	// Auto-create default config if it doesn't exist
	if err := config.EnsureClientConfig(*configPath); err != nil {
		fmt.Fprintf(os.Stderr, "init config: %v\n", err)
		os.Exit(1)
	}

	cfg, err := config.LoadClientConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}

	if err := applog.Init(cfg.Log.Level, cfg.Log.File); err != nil {
		fmt.Fprintf(os.Stderr, "init log: %v\n", err)
		os.Exit(1)
	}

	uuid, err := vless.UUIDFromString(cfg.Client.Server.UUID)
	if err != nil {
		applog.Error("parse uuid: %v", err)
		os.Exit(1)
	}

	s5 := &socks5.Server{
		ListenAddr:     cfg.Client.Socks5Listen,
		ServerAddr:     cfg.Client.Server.Address,
		WSPath:         cfg.Client.Server.WSPath,
		UUID:           uuid,
		TLSFingerprint: cfg.Client.Server.TLSFingerprint,
	}

	// Graceful shutdown on SIGINT/SIGTERM
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		applog.Info("shutting down...")
		os.Exit(0)
	}()

	applog.Info("starting socks5 proxy, remote=%s", cfg.Client.Server.Address)
	if err := s5.Start(); err != nil {
		applog.Error("socks5: %v", err)
		os.Exit(1)
	}
}
