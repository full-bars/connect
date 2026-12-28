package connect

// CarriedDohSettings are the DoH settings for a name the provider does not need
// itself, such as a question of the extender's DNS forwarder or the site of a
// camouflage splice. The only backups are DNS4EU and AdGuard: AliDNS, DNSPod
// and Yandex must never see a name from traffic the provider carries for
// others. The owner's named servers do not get these names either.
func CarriedDohSettings() *DohSettings {
	settings := DefaultDohSettings()
	settings.fixedServers = true
	settings.carriedNames = true
	settings.DnsResolverSettings.BackupDohServersIpv4 = carriedBackupDohUrlsIpv4()
	settings.DnsResolverSettings.BackupDohServersIpv6 = carriedBackupDohUrlsIpv6()
	return settings
}

// These lists are written out, so a backup added to the defaults does not get
// carried names.
func carriedBackupDohUrlsIpv4() []string {
	return []string{
		"https://86.54.11.100/dns-query",  // DNS4EU, unfiltered
		"https://94.140.14.140/dns-query", // AdGuard, unfiltered
	}
}

func carriedBackupDohUrlsIpv6() []string {
	return []string{
		"https://[2a13:1001::86:54:11:100]/dns-query", // DNS4EU, unfiltered
		"https://[2a10:50c0::1:ff]/dns-query",         // AdGuard, unfiltered
	}
}
