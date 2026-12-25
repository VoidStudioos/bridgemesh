package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/bundle"
	"github.com/VoidStudioos/bridgemesh/internal/config"
	"github.com/VoidStudioos/bridgemesh/internal/driver"
	"github.com/VoidStudioos/bridgemesh/internal/server"
	"github.com/VoidStudioos/bridgemesh/internal/watchdog"
)

const version = "1.6.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "drivers":
		for _, d := range driver.Catalog() {
			fmt.Printf("%-12s %-10s %s\n", d.ID, d.Category, d.Name)
		}
	case "pair":
		cmdPair(os.Args[2:])
	case "apply-bundle":
		cmdApplyBundle(os.Args[2:])
	case "version":
		fmt.Printf("bridgemesh v%s\n", version)
	default:
		usage()
		os.Exit(1)
	}
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "data/config.json", "path to config JSON")
	addr := fs.String("listen", "", "override listen address (e.g. :7788)")
	secret := fs.String("secret", "", "HMAC secret for pairing bundles")
	authToken := fs.String("auth-token", "", "optional Bearer token for /api/*")
	interval := fs.Duration("probe-interval", 30*time.Second, "background watchdog probe interval")
	_ = fs.Parse(args)

	store, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	listen := store.Get().ListenAddr
	if *addr != "" {
		listen = *addr
	}

	wd := watchdog.New(store, *interval, 2*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go wd.Start(ctx)

	srv := server.NewWithOptions(store, *secret, *authToken, wd)
	srv.AutoStartEnabledNative()
	log.Printf("BridgeMesh v%s listening on %s (watchdog every %s)", version, listen, *interval)
	httpSrv := &http.Server{
		Addr:         listen,
		Handler:      srv,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
	}
	log.Fatal(httpSrv.ListenAndServe())
}

func cmdPair(args []string) {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	hub := fs.String("hub", "127.0.0.1", "Iran hub public address")
	drv := fs.String("driver", "backhaul", "tunnel driver")
	tr := fs.String("transport", "tcpmux", "tunnel transport")
	port := fs.Int("port", 3080, "control port")
	secret := fs.String("secret", "", "HMAC secret")
	_ = fs.Parse(args)

	tok, err := bundle.GenerateToken(16)
	if err != nil {
		log.Fatal(err)
	}
	out, err := bundle.Encode(bundle.Payload{
		HubAddr:      *hub,
		Driver:       *drv,
		Transport:    *tr,
		ControlPort:  *port,
		ForwardPorts: []string{"443=443", "8443=8443"},
		Token:        tok,
	}, *secret)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(out)
}

func cmdApplyBundle(args []string) {
	fs := flag.NewFlagSet("apply-bundle", flag.ExitOnError)
	cfgPath := fs.String("config", "data/config.json", "path to config JSON")
	raw := fs.String("bundle", "", "bm1_... pairing bundle")
	secret := fs.String("secret", "", "HMAC secret")
	_ = fs.Parse(args)

	p, err := bundle.Decode(*raw, *secret)
	if err != nil {
		log.Fatalf("invalid bundle: %v", err)
	}
	store, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	err = store.Update(func(c *config.Config) {
		c.Role = config.RoleSpoke
		t := config.Tunnel{
			ID:           fmt.Sprintf("%s-%d", p.Driver, p.ControlPort),
			Name:         fmt.Sprintf("%s (%s)", p.Driver, p.Transport),
			Driver:       p.Driver,
			Transport:    p.Transport,
			Enabled:      true,
			Priority:     1,
			RemoteAddr:   p.HubAddr,
			ControlPort:  p.ControlPort,
			ForwardPorts: p.ForwardPorts,
			Token:        p.Token,
			UpdatedAt:    time.Now(),
		}
		c.Tunnels = append(c.Tunnels, t)
		c.ActiveTunnelID = t.ID
	})
	if err != nil {
		log.Fatalf("save config: %v", err)
	}
	fmt.Printf("Applied bundle for %s (%s) -> %s:%d\n", p.Driver, p.Transport, p.HubAddr, p.ControlPort)
}

func usage() {
	fmt.Println(`BridgeMesh — Open-source Iran⇄Foreign tunnel control plane

Usage:
  bridgemesh serve [-config data/config.json] [-listen :7788] [-secret ...] [-auth-token ...]
  bridgemesh drivers
  bridgemesh pair [-hub IP] [-driver backhaul] [-transport tcpmux] [-port 3080]
  bridgemesh apply-bundle -bundle bm1_... [-config data/config.json] [-secret ...]
  bridgemesh version`)
}
