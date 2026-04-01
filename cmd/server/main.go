package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/user/proxy/internal/config"
	applog "github.com/user/proxy/internal/log"
	"github.com/user/proxy/internal/server"
)

func main() {
	configPath := flag.String("config", "configs/server.yaml", "path to server config file")
	flag.Parse()

	// Auto-create default config if it doesn't exist
	if err := config.EnsureServerConfig(*configPath); err != nil {
		fmt.Fprintf(os.Stderr, "init config: %v\n", err)
		os.Exit(1)
	}

	cfg, err := config.LoadServerConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}

	if err := applog.Init(cfg.Log.Level, cfg.Log.File); err != nil {
		fmt.Fprintf(os.Stderr, "init log: %v\n", err)
		os.Exit(1)
	}

	srv, err := server.New(cfg)
	if err != nil {
		applog.Error("init server: %v", err)
		os.Exit(1)
	}

	// Graceful shutdown on SIGINT/SIGTERM
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		applog.Info("shutting down...")
		os.Exit(0)
	}()

	if err := srv.Start(); err != nil {
		applog.Error("server: %v", err)
		os.Exit(1)
	}
}
