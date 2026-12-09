package connect

// The provider-local rule at the nat. The packet policy judges a destination
// when a packet arrives. The host's addresses can change before the flow's
// socket opens, so the nat judges the numeric destination again. Every
// relationship but Network is checked: a same-network source is the owner's
// own device and may reach this host and its LAN.

import (
	"github.com/urnetwork/connect/protocol"
)

// refuse is the nat's check of one numeric destination ("ip:port").
func (self *providerNatDialPolicy) refuse(mode protocol.ProvideMode, address string) (*providerLocalGuard, error) {
	guard := self.guard()
	if guard == nil || mode == protocol.ProvideMode_Network {
		return nil, nil
	}
	return guard, guard.networks.inspectDial(address, guard.settings)
}

// withProviderDialPolicy copies the buffer settings so that this nat owns one
// policy slot, and a provider attaching later cannot change another nat that
// was built from the same settings.
func withProviderDialPolicy(settings *LocalUserNatSettings) (*LocalUserNatSettings, *providerNatDialPolicy) {
	policy := &providerNatDialPolicy{}
	copied := *settings
	if copied.UdpBufferSettings != nil {
		udpCopied := *copied.UdpBufferSettings
		udpCopied.providerDialPolicy = policy
		copied.UdpBufferSettings = &udpCopied
	}
	if copied.TcpBufferSettings != nil {
		tcpCopied := *copied.TcpBufferSettings
		tcpCopied.providerDialPolicy = policy
		copied.TcpBufferSettings = &tcpCopied
	}
	if copied.IcmpBufferSettings != nil {
		icmpCopied := *copied.IcmpBufferSettings
		icmpCopied.providerDialPolicy = policy
		copied.IcmpBufferSettings = &icmpCopied
	}
	return &copied, policy
}

func providerLocalGuardOf(policy SecurityPolicy) *providerLocalGuard {
	for {
		switch p := policy.(type) {
		case *reverseSecurityPolicy:
			policy = p.policy
		case *securityPolicy:
			return p.providerLocal
		default:
			return nil
		}
	}
}
