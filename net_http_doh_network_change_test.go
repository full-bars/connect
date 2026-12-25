package connect

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// What a cache learned about silent default servers ends with the network, and a
// lookup that began on the old network does not bring it back.
func TestDohNetworkChangeForgetsSilentDefaults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		network := newDohTierTestNetwork(t, []string{"https://192.0.2.1/dns-query"}, nil)
		settings := network.use(DefaultDohSettings())
		settings.IpVersion = 4
		cache := NewDohCache(settings)
		defer cache.Close()
		query := func(name string) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cache.Query(ctx, "A", name)
		}

		query("first.example")
		if cache.primaryState.downUntil.Load() == 0 {
			t.Fatal("silent default servers were not marked as down")
		}
		cache.NetworkChanged()
		if cache.primaryState.downUntil.Load() != 0 {
			t.Error("the mark survived the network change")
		}

		ended := make(chan struct{})
		go func() {
			defer close(ended)
			query("second.example")
		}()
		time.Sleep(time.Second)
		cache.NetworkChanged()
		<-ended
		if cache.primaryState.downUntil.Load() != 0 {
			t.Error("a lookup of the old network marked the default servers as down")
		}
	})
}

// Memory pressure releases the cache's pooled connections without forgetting
// that the default servers are silent: a short lookup after the shed still has
// time for the backups.
func TestDohShedMemoryKeepsSilentDefaultMark(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, backups := shippedDohTiers(4)
		network := newDohTierTestNetwork(t, backups, nil)
		settings := network.use(DefaultDohSettings())
		settings.IpVersion = 4
		cache := NewDohCache(settings)
		defer cache.Close()
		query := func(name string, timeout time.Duration) bool {
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			return 0 < len(cache.Query(ctx, "A", name))
		}

		if !query("first.example", 30*time.Second) {
			t.Fatal("the backups did not answer the first lookup")
		}
		if cache.primaryState.downUntil.Load() == 0 {
			t.Fatal("the silent default servers were not marked as down")
		}
		cache.ShedMemory()
		if cache.primaryState.downUntil.Load() == 0 {
			t.Error("the memory shed forgot the silent default servers")
		}
		if !query("second.example", 5*time.Second) {
			t.Error("the lookup after the memory shed was not answered by the backups")
		}
		time.Sleep(time.Minute)
	})
}

// A client strategy's memory shed keeps the silent default servers of its
// internal DoH resolver; a network change forgets them.
func TestClientStrategyShedAndNetworkChangeForSilentDefaults(t *testing.T) {
	settings := DefaultClientStrategySettings()
	settings.Log = NewNoopLogger()
	settings.InternalDohDomains = []string{"space.example"}
	strategy := NewClientStrategy(t.Context(), settings)
	defer strategy.Close()
	state := &strategy.internalDohResolver.getCache().primaryState
	state.observe(time.Now(), false, true)
	if state.downUntil.Load() == 0 {
		t.Fatal("silent default servers were not marked as down")
	}
	strategy.shedMemory()
	if state.downUntil.Load() == 0 {
		t.Error("the memory shed forgot the silent default servers")
	}
	strategy.networkChanged()
	if state.downUntil.Load() != 0 {
		t.Error("the network change kept the silent default servers")
	}
}

// The same holds for the bootstrap lookups of an extender client.
func TestExtenderNetworkChangeForgetsSilentDefaults(t *testing.T) {
	directory, _ := newTestExtenderDirectory(t, newTestClock(), nil)
	client := newTestBareExtenderNetworkClient(t, directory)
	states := []*dohPrimaryState{&client.dohStates.dual, &client.dohStates.ipv4, &client.dohStates.ipv6}
	for _, state := range states {
		state.observe(time.Now(), false, true)
		if state.downUntil.Load() == 0 {
			t.Fatal("silent default servers were not marked as down")
		}
	}
	client.networkChanged()
	for i, state := range states {
		if state.downUntil.Load() != 0 {
			t.Errorf("state %d: the mark survived the network change", i)
		}
	}
}
