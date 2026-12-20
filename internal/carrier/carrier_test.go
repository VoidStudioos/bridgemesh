package carrier

import (
	"strings"
	"testing"
)

func TestRenderCommands(t *testing.T) {
	for _, k := range []Kind{Direct, WSS, SixTo4, FourIn6} {
		out, err := RenderCommands(Spec{Name: "gre0", Kind: k, LocalIP: "1.1.1.1", RemoteIP: "2.2.2.2", InnerIP: "10.10.10.1/30"})
		if err != nil {
			t.Fatalf("carrier %s failed: %v", k, err)
		}
		if !strings.Contains(out, "gre0") {
			t.Fatalf("carrier %s output missing interface name: %s", k, out)
		}
	}
	l2tp := RenderL2TPPassThrough("gre0", "10.10.10.2")
	if !strings.Contains(l2tp, "500,4500,1701") {
		t.Fatalf("expected L2TP ports in output")
	}
}
