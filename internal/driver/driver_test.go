package driver

import (
	"testing"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

func TestAllCatalogDriversRenderConfig(t *testing.T) {
	cat := Catalog()
	if len(cat) < 15 {
		t.Fatalf("expected at least 15 drivers, got %d", len(cat))
	}
	for _, info := range cat {
		tun := config.Tunnel{
			ID:           "t-" + info.ID,
			Name:         info.Name,
			Driver:       info.ID,
			Transport:    info.Transports[0],
			RemoteAddr:   "198.51.100.1",
			ControlPort:  4000,
			ForwardPorts: []string{"443=443"},
			Token:        "secret",
		}
		for _, role := range []config.Role{config.RoleHub, config.RoleSpoke} {
			out, err := RenderConfig(tun, role)
			if err != nil {
				t.Fatalf("driver %s (%s) failed: %v", info.ID, role, err)
			}
			if out == "" {
				t.Fatalf("driver %s (%s) returned empty config", info.ID, role)
			}
		}
	}
}
