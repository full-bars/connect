package connect

import (
	"context"
	"net"
	"testing"

	"github.com/urnetwork/connect/protocol"
)

// Speed test connections are answered in memory and never reach the host, so
// they pass even at an address the host holds. Anything else there is refused.
func TestPolicyAllowsSyntheticSpeedAtAHostAddress(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	networks, _ := newTestProviderLocalNetworks(t, newTestProviderLocalRead(t, "198.18.1.1/32"))
	policy := newProviderSecurityPolicy(
		ctx,
		DefaultCfaaSecurityPolicySettings(),
		DefaultDmcaSecurityPolicySettings(),
		DefaultWebStandardSettings(),
		DefaultProviderLocalSecurityPolicySettings(),
		networks,
		DefaultSecurityPolicyStatsCollector(),
	)
	for _, c := range []struct {
		protocol IpProtocol
		want     SecurityPolicyResult
	}{
		{IpProtocolTcp, SecurityPolicyResultAllow},
		{IpProtocolUdp, SecurityPolicyResultIncident},
	} {
		ipPath := &IpPath{Version: 4, Protocol: c.protocol, DestinationIp: net.ParseIP("198.18.1.1"), DestinationPort: 80}
		got, err := policy.InspectIngress(protocol.ProvideMode_Public, ipPath, nil)
		if err != nil || got != c.want {
			t.Errorf("%v: result=%v err=%v, want %v", c.protocol, got, err, c.want)
		}
	}
}
