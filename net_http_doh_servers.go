package connect

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DnsServers are the DNS servers the owner of this process named. A DoH url is
// asked before the default DoH servers. An ip address is a plain DNS server
// that replaces the built-in plain DNS servers, which answer when DoH cannot.
type DnsServers struct {
	DohUrls   []string
	PlainIpv4 []string
	PlainIpv6 []string
}

func (self DnsServers) Empty() bool {
	return len(self.DohUrls) == 0 && len(self.PlainIpv4) == 0 && len(self.PlainIpv6) == 0
}

// ParseDnsServers reads a comma separated list of https DoH urls and ip
// addresses. "" and "off" name no server.
func ParseDnsServers(value string) (DnsServers, error) {
	servers := DnsServers{}
	if strings.EqualFold(strings.TrimSpace(value), "off") {
		return servers, nil
	}
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil && addr.Zone() == "" {
			if addr.Unmap().Is4() {
				servers.PlainIpv4 = append(servers.PlainIpv4, addr.Unmap().String())
			} else {
				servers.PlainIpv6 = append(servers.PlainIpv6, addr.String())
			}
			continue
		}
		u, err := url.Parse(entry)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			// the entry is not echoed: a url may carry a password
			return DnsServers{}, fmt.Errorf("each DNS server must be an ip address without a port, or an https DoH url without a user or a query")
		}
		servers.DohUrls = append(servers.DohUrls, entry)
	}
	return servers, nil
}

var (
	userDnsServers atomic.Pointer[DnsServers]
	// moves with each change, so a running cache rebuilds its server lists
	userDnsServersGeneration atomic.Uint64
	dohBackupDisabled        atomic.Bool
)

// SetUserDnsServers replaces the named servers of the process. Running caches
// follow on their next lookup. The zero value names none.
func SetUserDnsServers(servers DnsServers) {
	userDnsServers.Store(&servers)
	userDnsServersGeneration.Add(1)
}

// UserDnsServers returns the named servers of the process.
func UserDnsServers() DnsServers {
	if servers := userDnsServers.Load(); servers != nil {
		return *servers
	}
	return DnsServers{}
}

// SetDohBackupEnabled turns the backup DoH servers on or off and returns the
// previous value. They are on unless turned off.
func SetDohBackupEnabled(enabled bool) bool {
	return !dohBackupDisabled.Swap(!enabled)
}

// DohBackupEnabled reports whether the backup DoH servers are on.
func DohBackupEnabled() bool {
	return !dohBackupDisabled.Load()
}

// effectiveDohSettings is settings with the named servers applied. It returns
// settings itself when none apply, and never writes to the caller's values.
func effectiveDohSettings(settings *DohSettings) *DohSettings {
	servers := userDnsServers.Load()
	if servers == nil || servers.Empty() || settings.fixedServers || settings.DnsResolverSettings == nil {
		return settings
	}
	copied := *settings
	resolver := *settings.DnsResolverSettings
	if 0 < len(servers.DohUrls) && resolver.EnableRemoteDoh {
		// a url the settings already list keeps its place
		known := slices.Concat(resolver.RemoteDohUrlsIpv4, resolver.RemoteDohUrlsIpv6)
		added := []string{}
		for _, dohUrl := range servers.DohUrls {
			if !slices.Contains(known, dohUrl) {
				added = append(added, dohUrl)
			}
		}
		resolver.RemoteDohUrlsIpv4 = slices.Concat(added, resolver.RemoteDohUrlsIpv4)
		resolver.RemoteDohUrlsIpv6 = slices.Concat(added, resolver.RemoteDohUrlsIpv6)
		copied.NamedRemoteDohUrls = slices.Concat(servers.DohUrls, settings.NamedRemoteDohUrls)
	}
	if 0 < len(servers.PlainIpv4) || 0 < len(servers.PlainIpv6) {
		resolver.LocalDnsIpv4, resolver.LocalDnsIpv6 = servers.PlainIpv4, servers.PlainIpv6
		resolver.RemoteDnsIpv4, resolver.RemoteDnsIpv6 = servers.PlainIpv4, servers.PlainIpv6
	}
	copied.DnsResolverSettings = &resolver
	return &copied
}

// dohView is a cache's settings and server lists under one set of named
// servers, with the hostname-form DoH server names that settings carry.
type dohView struct {
	generation     uint64
	settings       *DohSettings
	lists          *dohServerLists
	dohServerNames map[string]bool
}

func collectDohServerNames(settings *DohSettings) map[string]bool {
	dohServerNames := map[string]bool{}
	if settings == nil || settings.DnsResolverSettings == nil {
		return dohServerNames
	}
	rs := settings.DnsResolverSettings
	dohUrlLists := [][]string{
		rs.RemoteDohUrlsIpv4,
		rs.RemoteDohUrlsIpv6,
		rs.LocalDohUrlsIpv4,
		rs.LocalDohUrlsIpv6,
		rs.BackupDohServersIpv4,
		rs.BackupDohServersIpv6,
	}
	for _, dohUrls := range dohUrlLists {
		for _, dohUrl := range dohUrls {
			u, err := url.Parse(strings.TrimSpace(dohUrl))
			if err != nil {
				continue
			}
			host := u.Hostname()
			if host == "" {
				continue
			}
			if _, err := netip.ParseAddr(host); err != nil {
				dohServerNames[strings.ToLower(host)] = true
			}
		}
	}
	return dohServerNames
}

func (self *DohCache) view() (*DohSettings, *dohServerLists, map[string]bool) {
	generation := userDnsServersGeneration.Load()
	if view := self.currentView.Load(); view != nil && view.generation == generation {
		return view.settings, view.lists, view.dohServerNames
	}
	settings := effectiveDohSettings(self.settings)
	lists := self.servers
	dohServerNames := self.dohServerNames
	if settings != self.settings {
		lists = newDohServerLists(settings)
		dohServerNames = collectDohServerNames(settings)
	}
	self.currentView.Store(&dohView{
		generation:     generation,
		settings:       settings,
		lists:          lists,
		dohServerNames: dohServerNames,
	})
	return settings, lists, dohServerNames
}

// backupDohUrlsFor are the backups that go with primaries. The shipped
// public backups go only with the shipped default servers: a caller that
// replaced those keeps its names with its own servers.
func backupDohUrlsFor(settings *DohSettings, primaries []string, ipVersion int) []string {
	if settings == nil || settings.DnsResolverSettings == nil {
		return nil
	}
	defaults := DefaultDnsResolverSettings()
	backups4 := settings.DnsResolverSettings.BackupDohServersIpv4
	backups6 := settings.DnsResolverSettings.BackupDohServersIpv6
	if ipVersion != 6 && (slices.Equal(backups4, defaults.BackupDohServersIpv4) || slices.Equal(backups4, carriedBackupDohUrlsIpv4())) {
		for _, dohUrl := range defaults.RemoteDohUrlsIpv4 {
			if !slices.Contains(primaries, dohUrl) {
				backups4 = nil
				break
			}
		}
	}
	if ipVersion != 4 && (slices.Equal(backups6, defaults.BackupDohServersIpv6) || slices.Equal(backups6, carriedBackupDohUrlsIpv6())) {
		for _, dohUrl := range defaults.RemoteDohUrlsIpv6 {
			if !slices.Contains(primaries, dohUrl) {
				backups6 = nil
				break
			}
		}
	}
	if remoteIpv6Unroutable(settings) {
		backups6 = nil
		if ipVersion == 6 {
			backups4 = nil
		}
	}
	return dohUrlsFor(backups4, backups6, ipVersion)
}

// backupDohUrls are the servers to ask after the primaries, none when the
// backups are off.
func backupDohUrls(lists *dohServerLists) []string {
	if lists == nil || dohBackupDisabled.Load() {
		return nil
	}
	return lists.backup
}

// queryRemoteTiered asks the primary remote DoH servers, and the backup
// servers only when none of the primaries responded. A response of any kind, a
// failure code included, is a primary that works.
func (self *DohCache) queryRemoteTiered(
	ctx context.Context,
	settings *DohSettings,
	lists *dohServerLists,
	recordType string,
	domain string,
) *dohQueryResult {
	primaries := lists.remoteDohUrls(settings)
	backups := backupDohUrls(lists)
	if len(primaries) == 0 {
		return newDohQueryResult()
	}
	primaryCtx, cancel, primarySettings := ctx, context.CancelFunc(func() {}), settings
	if 0 < len(backups) {
		primaryCtx, cancel, primarySettings = self.primaryState.bound(ctx, settings, len(primaries))
	}
	defer cancel()
	result := self.remoteClient.queryResult(primaryCtx, primaries, recordType, primarySettings, domain)
	self.primaryState.observe(result.Responded, result.Exhausted)
	if len(backups) == 0 || !result.Exhausted || ctx.Err() != nil {
		return result
	}
	return self.remoteClient.queryResult(ctx, backups, recordType, settings, domain)
}

// forwardRemoteTiered is queryRemoteTiered for an opaque raw forwarding.
func (self *DohCache) forwardRemoteTiered(
	ctx context.Context,
	settings *DohSettings,
	lists *dohServerLists,
	qType dnsmessage.Type,
	domain string,
) dohForwardResult {
	primaries := lists.remoteDohUrls(settings)
	backups := backupDohUrls(lists)
	if len(primaries) == 0 {
		return dohForwardResult{}
	}
	primaryCtx, cancel, primarySettings := ctx, context.CancelFunc(func() {}), settings
	if 0 < len(backups) {
		primaryCtx, cancel, primarySettings = self.primaryState.bound(ctx, settings, len(primaries))
	}
	defer cancel()
	result := self.remoteClient.forwardRaw(primaryCtx, primaries, qType, primarySettings, domain)
	self.primaryState.observe(result.responded, result.exhausted)
	if len(backups) == 0 || !result.exhausted || ctx.Err() != nil {
		return result
	}
	return self.remoteClient.forwardRaw(ctx, backups, qType, settings, domain)
}

// How long a cache keeps part of each lookup for the backups after no primary
// responded.
const dohPrimaryDownExpiration = 5 * time.Minute

// dohPrimaryState remembers that a cache's primaries last gave no response. It
// does not stop them being asked: every lookup still asks them first.
type dohPrimaryState struct {
	downUntil atomic.Int64
}

// bound is the context and settings of the primary stage. While the primaries
// are down and the lookup has a deadline, they get half of the time that is
// left, with their launches close enough together that all of them are asked
// within it. Otherwise nothing changes, so a slow link loses no time.
func (self *dohPrimaryState) bound(ctx context.Context, settings *DohSettings, primaryCount int) (context.Context, context.CancelFunc, *DohSettings) {
	if self != nil && time.Now().UnixNano() < self.downUntil.Load() && 0 < primaryCount {
		if deadline, ok := ctx.Deadline(); ok {
			share := time.Until(deadline) / 2
			boundCtx, cancel := context.WithTimeout(ctx, share)
			bounded := *settings
			bounded.DohServerStagger = min(settings.DohServerStagger, share/time.Duration(2*primaryCount))
			return boundCtx, cancel, &bounded
		}
	}
	return ctx, func() {}, settings
}

func (self *dohPrimaryState) observe(responded bool, exhausted bool) {
	if self == nil {
		return
	}
	if responded {
		self.downUntil.Store(0)
	} else if exhausted {
		self.downUntil.Store(time.Now().Add(dohPrimaryDownExpiration).UnixNano())
	}
}

// dohExhausted reports that every server was asked and none responded. A
// caller that gave up early says nothing about the servers.
func dohExhausted(ctx context.Context, launched int, serverCount int, responded bool) bool {
	return 0 < serverCount && serverCount <= launched && !responded && !errors.Is(ctx.Err(), context.Canceled)
}
