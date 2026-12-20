package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

// Snapshot is a checksummed JSON export of a BridgeMesh node configuration.
type Snapshot struct {
	Version   string        `json:"version"`
	CreatedAt time.Time     `json:"created_at"`
	SHA256    string        `json:"sha256"`
	Config    config.Config `json:"config"`
}

// Export serializes cfg into a verified Snapshot.
func Export(cfg config.Config, version string) (Snapshot, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return Snapshot{}, err
	}
	sum := sha256.Sum256(raw)
	return Snapshot{
		Version:   version,
		CreatedAt: time.Now(),
		SHA256:    hex.EncodeToString(sum[:]),
		Config:    cfg,
	}, nil
}

// Verify checks the integrity of a Snapshot before restoring it.
func Verify(s Snapshot) error {
	raw, err := json.Marshal(s.Config)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != s.SHA256 {
		return errors.New("backup checksum mismatch")
	}
	return nil
}
