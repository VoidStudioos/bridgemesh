package backup

import (
	"testing"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

func TestExportAndVerify(t *testing.T) {
	cfg := config.DefaultConfig()
	snap, err := Export(cfg, "0.3.0")
	if err != nil {
		t.Fatalf("export failed: %v", err)
	}
	if err := Verify(snap); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	snap.Config.NodeName = "tampered"
	if err := Verify(snap); err == nil {
		t.Fatalf("expected checksum mismatch on tampered snapshot")
	}
}
