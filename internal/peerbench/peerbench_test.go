package peerbench

import (
	"testing"

	"github.com/VoidStudioos/bridgemesh/internal/dataplane"
)

func TestExecuteClientProbeThroughputAndStability(t *testing.T) {
	wires := []dataplane.TransportWire{
		dataplane.WireStealth,
		dataplane.WireChameleon,
		dataplane.WireWSS,
		dataplane.WireLedger,
		dataplane.WireTCP,
	}
	for _, w := range wires {
		port, cleanup, err := StartEphemeralServer("127.0.0.1", 0, w, "bench-secret")
		if err != nil {
			t.Fatalf("start server (%s): %v", w, err)
		}
		res := ExecuteClientProbe("127.0.0.1", port, w, "bench-secret", 256*1024)
		cleanup()

		if !res.Reachable || !res.SurvivedDPI {
			t.Fatalf("wire %s failed probe: %+v", w, res)
		}
		if res.DownloadMbps <= 0 || res.UploadMbps <= 0 {
			t.Fatalf("wire %s expected positive Mbps, got dl=%v ul=%v", w, res.DownloadMbps, res.UploadMbps)
		}
		if res.StabilityScore < 70 {
			t.Fatalf("wire %s expected high loopback stability, got %d", w, res.StabilityScore)
		}
	}
}
