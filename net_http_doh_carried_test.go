package connect

import (
	"slices"
	"testing"
)

// Names the provider resolves for others have their own two backups, which are
// shipped backups too. The provider's own lookups keep all five.
func TestCarriedDohSettingsBackups(t *testing.T) {
	want4 := []string{"https://86.54.11.100/dns-query", "https://94.140.14.140/dns-query"}
	want6 := []string{"https://[2a13:1001::86:54:11:100]/dns-query", "https://[2a10:50c0::1:ff]/dns-query"}
	defaults := DefaultDnsResolverSettings()
	if len(defaults.BackupDohServersIpv4) != 5 || len(defaults.BackupDohServersIpv6) != 4 {
		t.Errorf("the provider's own lookups lost a backup: %v %v", defaults.BackupDohServersIpv4, defaults.BackupDohServersIpv6)
	}
	for _, test := range []struct {
		ipVersion int
		want      []string
	}{
		{4, want4},
		{6, want6},
		{0, slices.Concat(want4, want6)},
	} {
		settings := CarriedDohSettings()
		settings.IpVersion = test.ipVersion
		got := slices.Sorted(slices.Values(newDohServerLists(settings).backup))
		if want := slices.Sorted(slices.Values(test.want)); !slices.Equal(got, want) {
			t.Errorf("ip version %d: carried backups %v, want %v", test.ipVersion, got, want)
		}
		for _, dohUrl := range got {
			if !slices.Contains(slices.Concat(defaults.BackupDohServersIpv4, defaults.BackupDohServersIpv6), dohUrl) {
				t.Errorf("carried backup %s is not a shipped backup", dohUrl)
			}
		}
	}
}

// A caller that replaces the default servers does not send its names to the
// two carried backups.
func TestCarriedDohBackupsGoWithTheDefaultServers(t *testing.T) {
	own := CarriedDohSettings()
	own.IpVersion = 4
	own.DnsResolverSettings.RemoteDohUrlsIpv4 = []string{"https://192.0.2.1/dns-query"}
	if got := newDohServerLists(own).backup; len(got) != 0 {
		t.Errorf("own v4 servers got backups %v", got)
	}
	own6 := CarriedDohSettings()
	own6.IpVersion = 6
	own6.DnsResolverSettings.RemoteDohUrlsIpv6 = []string{"https://[2001:db8::1]/dns-query"}
	if got := newDohServerLists(own6).backup; len(got) != 0 {
		t.Errorf("own v6 servers got backups %v", got)
	}
}
