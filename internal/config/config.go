package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// generateUUID generates a random UUID v4 string.
func generateUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}

// generateWSPath generates a random 16-char hex WebSocket path.
func generateWSPath() string {
	var b [8]byte
	rand.Read(b[:])
	return "/" + hex.EncodeToString(b[:])
}

// ensureDir creates the directory (and parents) for the given file path if it doesn't exist.
func ensureDir(filePath string) error {
	dir := filepath.Dir(filePath)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0755)
}

// EnsureServerConfig checks if the config file exists; if not, creates a default one
// with a random UUID and ws_path. Returns the config path actually used.
func EnsureServerConfig(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil // config exists
	}

	if err := ensureDir(path); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	uuid := generateUUID()
	wsPath := generateWSPath()

	defaultCfg := fmt.Sprintf(`server:
  listen: "0.0.0.0:443"
  tls:
    cert: "/etc/ssl/certs/your-domain.crt"
    key:  "/etc/ssl/private/your-domain.key"
  ws_path: "%s"
  users:
    - uuid: "%s"
      name: "user1"

log:
  level: "info"
  file: "/var/log/proxy/server.log"
`, wsPath, uuid)

	if err := os.WriteFile(path, []byte(defaultCfg), 0600); err != nil {
		return fmt.Errorf("write default config: %w", err)
	}
	fmt.Printf("generated default config: %s\n", path)
	fmt.Printf("  uuid:    %s\n", uuid)
	fmt.Printf("  ws_path: %s\n", wsPath)
	return nil
}

// EnsureClientConfig checks if the config file exists; if not, creates a default one
// with a random UUID and ws_path.
func EnsureClientConfig(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}

	if err := ensureDir(path); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	uuid := generateUUID()
	wsPath := generateWSPath()

	defaultCfg := fmt.Sprintf(`client:
  socks5_listen: "127.0.0.1:1080"
  server:
    address: "your-domain.com:443"
    tls: true
    ws_path: "%s"
    uuid: "%s"
    tls_fingerprint: "chrome"

log:
  level: "info"
  file: "./client.log"
`, wsPath, uuid)

	if err := os.WriteFile(path, []byte(defaultCfg), 0600); err != nil {
		return fmt.Errorf("write default config: %w", err)
	}
	fmt.Printf("generated default config: %s\n", path)
	fmt.Printf("  uuid:    %s\n", uuid)
	fmt.Printf("  ws_path: %s\n", wsPath)
	fmt.Println("  please edit the config before running again")
	return nil
}

// ensureLogDir creates the log file's parent directory if it doesn't exist.
func EnsureLogDir(logFile string) error {
	if logFile == "" {
		return nil
	}
	return ensureDir(logFile)
}

type ServerConfig struct {
	Server struct {
		Listen string `yaml:"listen"`
		TLS    struct {
			Cert string `yaml:"cert"`
			Key  string `yaml:"key"`
		} `yaml:"tls"`
		WSPath string `yaml:"ws_path"`
		Users  []User `yaml:"users"`
	} `yaml:"server"`
	Log LogConfig `yaml:"log"`
}

type User struct {
	UUID string `yaml:"uuid"`
	Name string `yaml:"name"`
}

type ClientConfig struct {
	Client struct {
		Socks5Listen string `yaml:"socks5_listen"`
		Server       struct {
			Address        string `yaml:"address"`
			TLS            bool   `yaml:"tls"`
			WSPath         string `yaml:"ws_path"`
			UUID           string `yaml:"uuid"`
			TLSFingerprint string `yaml:"tls_fingerprint"`
		} `yaml:"server"`
	} `yaml:"client"`
	Log LogConfig `yaml:"log"`
}

type LogConfig struct {
	Level string `yaml:"level"`
	File  string `yaml:"file"`
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg ServerConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Server.Listen == "" {
		cfg.Server.Listen = "0.0.0.0:443"
	}
	if cfg.Server.WSPath == "" {
		return nil, fmt.Errorf("ws_path is required")
	}
	if len(cfg.Server.Users) == 0 {
		return nil, fmt.Errorf("at least one user is required")
	}
	if err := EnsureLogDir(cfg.Log.File); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	return &cfg, nil
}

func LoadClientConfig(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg ClientConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Client.Socks5Listen == "" {
		cfg.Client.Socks5Listen = "127.0.0.1:1080"
	}
	if cfg.Client.Server.Address == "" {
		return nil, fmt.Errorf("server address is required")
	}
	if cfg.Client.Server.UUID == "" {
		return nil, fmt.Errorf("uuid is required")
	}
	if cfg.Client.Server.WSPath == "" {
		return nil, fmt.Errorf("ws_path is required")
	}
	if cfg.Client.Server.TLSFingerprint == "" {
		cfg.Client.Server.TLSFingerprint = "chrome"
	}
	if err := EnsureLogDir(cfg.Log.File); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	return &cfg, nil
}
