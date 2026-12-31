package connect

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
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
// addresses. "" and "off" name no server. A server named twice counts once.
func ParseDnsServers(value string) (DnsServers, error) {
	servers := DnsServers{}
	add := func(list []string, server string) []string {
		if slices.Contains(list, server) {
			return list
		}
		return append(list, server)
	}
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
				servers.PlainIpv4 = add(servers.PlainIpv4, addr.Unmap().String())
			} else {
				servers.PlainIpv6 = add(servers.PlainIpv6, addr.String())
			}
			continue
		}
		u, err := url.Parse(entry)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(entry, "?#") || !validDohPort(u.Port()) {
			// the entry is not echoed: a url may carry a password
			return DnsServers{}, fmt.Errorf("each DNS server must be an ip address without a port, or an https DoH url without a user, a query or a fragment, and with a port from 1 to 65535 if any")
		}
		servers.DohUrls = add(servers.DohUrls, entry)
	}
	return servers, nil
}

// validDohPort reports whether a url with this port can be dialed. A url without
// one uses the default port.
func validDohPort(port string) bool {
	if port == "" {
		return true
	}
	number, err := strconv.Atoi(port)
	return err == nil && 0 < number && number <= 65535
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
	if settings.fixedServers || settings.DnsResolverSettings == nil {
		return settings
	}
	if settings.FollowIngressCountry {
		settings = ingressDohSettings(settings, IngressCountryCode())
	}
	settings = userDohSettings(settings)
	if settings.IngressCountryCode != "" {
		// last, so nothing above can put a plain server back
		settings = encryptedOnlyDohSettings(settings)
	}
	return settings
}

func userDohSettings(settings *DohSettings) *DohSettings {
	servers := userDnsServers.Load()
	if servers == nil || servers.Empty() {
		return settings
	}
	copied := *settings
	resolver := *settings.DnsResolverSettings
	if 0 < len(servers.DohUrls) && resolver.EnableRemoteDoh {
		// a url the settings already list keeps its place
		known := slices.Concat(resolver.RemoteDohUrlsIpv4, resolver.RemoteDohUrlsIpv6)
		added := []string{}
		for _, dohUrl := range servers.DohUrls {
			if !slices.Contains(known, dohUrl) && !slices.Contains(added, dohUrl) {
				added = append(added, dohUrl)
			}
		}
		resolver.RemoteDohUrlsIpv4 = slices.Concat(added, resolver.RemoteDohUrlsIpv4)
		resolver.RemoteDohUrlsIpv6 = slices.Concat(added, resolver.RemoteDohUrlsIpv6)
		copied.NamedRemoteDohUrls = slices.Concat(servers.DohUrls, settings.NamedRemoteDohUrls)
		// a preset the owner also named is the owner's choice
		copied.presetDohUrls = slices.DeleteFunc(slices.Clone(settings.presetDohUrls), func(u string) bool {
			return slices.Contains(servers.DohUrls, u)
		})
		// a race would ask the default servers at the same moment, so every lookup
		// gives the named servers the stagger
		copied.DohServerRaceMaxInFlight = 0
	}
	if 0 < len(servers.PlainIpv4) || 0 < len(servers.PlainIpv6) {
		resolver.LocalDnsIpv4, resolver.LocalDnsIpv6 = servers.PlainIpv4, servers.PlainIpv6
		resolver.RemoteDnsIpv4, resolver.RemoteDnsIpv6 = servers.PlainIpv4, servers.PlainIpv6
		copied.namedPlainDns = true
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
	// whether named servers changed the settings of the cache
	named bool
	// the lead servers, their share of the request slots and the operator
	// pairs of the changed settings (see dohClient)
	leadDohUrls map[string]bool
	followerSem chan struct{}
	siblings    map[string]string
}

// client is a client of the cache under the view: the client itself, or a copy
// that shares its connections, slots and stats and has the view's servers.
func (self *dohView) client(client *dohClient) *dohClient {
	if !self.named {
		return client
	}
	copied := *client
	copied.servers = self.lists
	copied.leadDohUrls = self.leadDohUrls
	copied.followerSem = self.followerSem
	copied.siblings = self.siblings
	return &copied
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

func (self *DohCache) view() *dohView {
	// both counters only grow, so their sum changes when either does
	generation := userDnsServersGeneration.Load() + ingressCountryGeneration.Load()
	if view := self.currentView.Load(); view != nil && view.generation == generation {
		return view
	}
	view := &dohView{
		generation:     generation,
		settings:       effectiveDohSettings(self.settings),
		lists:          self.servers,
		dohServerNames: self.dohServerNames,
	}
	if view.settings != self.settings {
		view.named = true
		view.lists = newDohServerLists(view.settings)
		view.dohServerNames = collectDohServerNames(view.settings)
		view.leadDohUrls = dohLeadUrls(view.settings)
		view.followerSem = newDohFollowerSem(maxConcurrentHttpRequests(view.settings), view.settings.DohServerLeadReserve, view.leadDohUrls)
		view.siblings = dohServerSiblings(view.settings.DnsResolverSettings)
	}
	self.currentView.Store(view)
	return view
}

// backupDohUrlsFor are the backups that go with primaries. The shipped
// public backups go only with the shipped default servers: a caller that
// replaced those keeps its names with its own servers. The ipv6 backups are
// left out while the remote path cannot carry ipv6, as the ipv6 primaries are.
func backupDohUrlsFor(settings *DohSettings, primaries []string, ipVersion int, ipv6Unroutable bool) []string {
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
	if ipv6Unroutable {
		backups6 = nil
	}
	return dohUrlsFor(backups4, backups6, ipVersion)
}

// backupDohUrls are the servers a lookup of the owner asks after the primaries
// now, none when the backups are off.
func (self *dohServerLists) backupDohUrls(settings *DohSettings) []string {
	if self == nil || dohBackupDisabled.Load() {
		return nil
	}
	if remoteIpv6Unroutable(settings) {
		return self.backupIpv6Unroutable
	}
	return self.backup
}

// oneShotBackupDohUrls is backupDohUrls for a lookup outside a cache. The
// backups follow the asked ip version.
func oneShotBackupDohUrls(settings *DohSettings, ipVersion int) []string {
	if dohBackupDisabled.Load() {
		return nil
	}
	return backupDohUrlsFor(settings, remoteDohUrlsWithIpv6(settings, ipVersion, false), ipVersion, remoteIpv6Unroutable(settings))
}

// backupClient is the client the backups are asked on. It shares everything
// with the primaries' client but the request slots, which silent primaries hold
// until their lookups end.
func (self *dohClient) backupClient() *dohClient {
	copied := *self
	copied.httpSem = self.backupSem
	copied.primarySem = nil
	copied.followerSem = nil
	copied.leadDohUrls = nil
	return &copied
}

// probeParentCtx returns the cache lifecycle context when this client belongs
// to a cache, or nil for one-shot lookups.
func (self *dohClient) probeParentCtx() context.Context {
	if self != nil && self.lifecycle != nil {
		return self.lifecycle.ctx
	}
	return nil
}

// queryTiered asks the primary servers, and the backup servers only when none
// of the primaries responded (or only gave a private last-resort address for a
// public platform name). While the primaries are marked down, askWhileDown
// probes them without waiting for dead servers.
func (self *dohClient) queryTiered(
	ctx context.Context,
	state *dohPrimaryState,
	family *dohFamilyStage,
	settings *DohSettings,
	primaries []string,
	backups []string,
	recordType string,
	domains ...string,
) *dohQueryResult {
	family.setState(state)
	ask := func(runCtx context.Context, runClient *dohClient, runSettings *DohSettings, dohUrls []string) *dohQueryResult {
		return runClient.queryResult(runCtx, dohUrls, recordType, runSettings, domains...)
	}
	toStageReply := func(result *dohQueryResult) dohStageReply[*dohQueryResult] {
		lastResort := result.lastResortOnly()
		return dohStageReply[*dohQueryResult]{
			value:        result,
			answered:     0 < len(result.AddrTtls) || 0 < len(result.Txts),
			miss:         result.Miss,
			responded:    result.Responded && !lastResort,
			anyResponded: result.Responded || result.AnyResponded,
			exhausted:    result.Exhausted,
			lastResort:   lastResort,
		}
	}
	if 0 < len(backups) && state.down() {
		var askOther dohUrlStage[*dohQueryResult]
		var askedOther atomic.Bool
		if family != nil && family.other != nil {
			askOther = func(runCtx context.Context, runClient *dohClient, runSettings *DohSettings, dohUrls []string) dohStageReply[*dohQueryResult] {
				askedOther.Store(true)
				return toStageReply(ask(runCtx, runClient, runSettings, dohUrls))
			}
		}
		reply := askWhileDown(ctx, self.probeParentCtx(), self, state, family, settings, primaries, backups, func(runCtx context.Context, runClient *dohClient, runSettings *DohSettings, dohUrls []string) dohStageReply[*dohQueryResult] {
			return toStageReply(ask(runCtx, runClient, runSettings, dohUrls))
		}, askOther)
		if reply.value == nil {
			if !askedOther.Load() && family.waitOtherRespondedWithoutAddress(ctx) {
				if others := family.otherDohUrls(settings, primaries); 0 < len(others) && ctx.Err() == nil {
					return ask(ctx, self, settings, others)
				}
			}
			return newDohQueryResult()
		}
		reply.value.BriefMiss = reply.capped
		if reply.fromBackup {
			reply.value.FromBackup = true
		}
		if !reply.responded && !reply.lastResort && !askedOther.Load() && family.waitOtherRespondedWithoutAddress(ctx) {
			if others := family.otherDohUrls(settings, primaries); 0 < len(others) && ctx.Err() == nil {
				return ask(ctx, self, settings, others)
			}
		}
		return reply.value
	}
	startTime := time.Now()
	result := ask(ctx, self, settings, primaries)
	state.observe(startTime, result.Responded || result.AnyResponded, result.Exhausted)
	family.end(result.Responded, 0 < len(result.AddrTtls))
	lastResort := result.lastResortOnly()
	if len(backups) == 0 || !(result.Exhausted || lastResort) {
		return result
	}
	if lastResort {
		// a private answer is only a last resort: before returning it, ask the
		// other family's defaults the way a lookup with no answer does, then
		// the backups, then wait for that family's silent stage
		askedOther := false
		if family.otherResponded(ctx) {
			if others := family.otherDohUrls(settings, primaries); 0 < len(others) && ctx.Err() == nil {
				askedOther = true
				if other := ask(ctx, self, settings, others); 0 < len(other.AddrTtls) {
					return other
				}
			}
		}
		if ctx.Err() == nil && !dohBackupDisabled.Load() {
			backupCtx, cancel := context.WithTimeout(ctx, dohLastResortWait)
			defer cancel()
			hurried := *settings
			hurried.DohServerStagger = 0
			if backup := ask(backupCtx, self.backupClient(), &hurried, backups); 0 < len(backup.AddrTtls) {
				backup.FromBackup = true
				return backup
			}
		}
		if !askedOther && family.waitOtherRespondedWithoutAddress(ctx) {
			if others := family.otherDohUrls(settings, primaries); 0 < len(others) && ctx.Err() == nil {
				if other := ask(ctx, self, settings, others); 0 < len(other.AddrTtls) {
					return other
				}
			}
		}
		return result
	}
	askedOther := false
	if family.otherResponded(ctx) {
		if others := family.otherDohUrls(settings, primaries); 0 < len(others) && ctx.Err() == nil {
			askedOther = true
			result = ask(ctx, self, settings, others)
			if !result.Exhausted {
				return result
			}
		}
	}
	// the switch is read again: it may have been turned off since the lookup began
	if ctx.Err() == nil && !dohBackupDisabled.Load() {
		result = ask(ctx, self.backupClient(), settings, backups)
		result.FromBackup = true
		if result.Responded {
			return result
		}
	}
	if !askedOther && family.waitOtherRespondedWithoutAddress(ctx) {
		if others := family.otherDohUrls(settings, primaries); 0 < len(others) && ctx.Err() == nil {
			return ask(ctx, self, settings, others)
		}
	}
	return result
}

// forwardTiered is queryTiered for an opaque raw forwarding.
func (self *dohClient) forwardTiered(
	ctx context.Context,
	state *dohPrimaryState,
	settings *DohSettings,
	primaries []string,
	backups []string,
	qType dnsmessage.Type,
	domain string,
) dohForwardResult {
	if 0 < len(backups) && state.down() {
		reply := askWhileDown(ctx, self.probeParentCtx(), self, state, nil, settings, primaries, backups, func(runCtx context.Context, runClient *dohClient, runSettings *DohSettings, dohUrls []string) dohStageReply[dohForwardResult] {
			res := runClient.forwardRaw(runCtx, dohUrls, qType, runSettings, domain)
			answered := res.usable && dohWireHasAnswer(res.response, qType)
			return dohStageReply[dohForwardResult]{
				value:        res,
				answered:     answered,
				miss:         res.usable && !answered,
				final:        res.usable,
				responded:    res.responded,
				anyResponded: res.responded,
				exhausted:    res.exhausted,
			}
		}, nil)
		res := reply.value
		if reply.fromBackup {
			res.fromBackup = true
		}
		if reply.capped && res.usable {
			res.response = clampDohNegativeTtl(res.response, settings.MinCacheTtl)
		}
		return res
	}
	startTime := time.Now()
	result := self.forwardRaw(ctx, primaries, qType, settings, domain)
	state.observe(startTime, result.responded, result.exhausted)
	// the switch is read again: it may have been turned off since the lookup began
	if len(backups) == 0 || !result.exhausted || ctx.Err() != nil || dohBackupDisabled.Load() {
		return result
	}
	result = self.backupClient().forwardRaw(ctx, backups, qType, settings, domain)
	result.fromBackup = true
	return result
}

// How long the primaries stay marked down after they last gave no response.
const dohPrimaryDownExpiration = 5 * time.Minute

// dohPrimaryState remembers that a cache's primaries last gave no response.
type dohPrimaryState struct {
	downUntil atomic.Int64
	// the default asked first while down, in turn (askWhileDown)
	probeNext atomic.Uint64

	stateLock sync.Mutex
	// when a primary last responded to any lookup, or the network changed.
	// What a lookup that began before it did not get says nothing.
	respondedAt time.Time
	// when the lookup that observed this state last began; afterDual keeps a
	// family response since then from taking a stale dual mark.
	lookupStart time.Time
}

func (self *dohPrimaryState) down() bool {
	return self != nil && time.Now().UnixNano() < self.downUntil.Load()
}

// knownHealthy reports whether this state has seen a default server respond
// and is not currently marked down.
func (self *dohPrimaryState) knownHealthy() bool {
	if self == nil || self.down() {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.respondedAt.IsZero()
}

// reset forgets what the last network showed, also of the lookups that still
// run.
func (self *dohPrimaryState) reset() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.respondedAt = time.Now()
	self.downUntil.Store(0)
}

// responded records that a default server responded now: the defaults are not
// all silent, and a lookup that began before this and got no answer says
// nothing about them.
func (self *dohPrimaryState) responded() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.respondedAt = time.Now()
	self.downUntil.Store(0)
}

// respondedAfter reports whether a default server responded after startTime.
func (self *dohPrimaryState) respondedAfter(startTime time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.respondedAt.After(startTime)
}

// lastLookupResponded reports whether a default server responded since the
// last observed lookup began.
func (self *dohPrimaryState) lastLookupResponded() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.respondedAt.IsZero() && !self.respondedAt.Before(self.lookupStart)
}

// observe records how the primary stage of a lookup that began at startTime
// ended. A lookup that got no response says nothing when a primary responded to
// another one meanwhile: its name is slow, and the name may be a stranger's.
func (self *dohPrimaryState) observe(startTime time.Time, responded bool, exhausted bool) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lookupStart = startTime
	if responded {
		self.respondedAt = time.Now()
		self.downUntil.Store(0)
	} else if exhausted && !self.respondedAt.After(startTime) {
		self.downUntil.Store(time.Now().Add(dohPrimaryDownExpiration).UnixNano())
	}
}

// dohServerEvidence is when each server of a client last responded to any
// lookup, and when it last failed to with no response since. Safe for concurrent
// use. A nil one knows nothing.
type dohServerEvidence struct {
	stateLock   sync.Mutex
	respondedAt map[string]time.Time
	failedAt    map[string]time.Time

	// the admitted requests, each holding a memory reservation, and the
	// launchers blocked on the memory target
	reservations  atomic.Int64
	memoryWaiters atomic.Int64
}

func (self *dohServerEvidence) addReservation(count int64) {
	if self != nil {
		self.reservations.Add(count)
	}
}

func (self *dohServerEvidence) holdsMemory() bool {
	return self != nil && 0 < self.reservations.Load()
}

// beginMemoryWait counts a launcher blocked on the memory target until the
// returned function is called.
func (self *dohServerEvidence) beginMemoryWait() func() {
	if self == nil {
		return func() {}
	}
	self.memoryWaiters.Add(1)
	return func() {
		self.memoryWaiters.Add(-1)
	}
}

// behindForeignMemory reports that a launcher is blocked on a memory target of
// which this cache holds nothing. The wait, and a wait for the request slot of
// that launcher, says nothing about the servers.
func (self *dohServerEvidence) behindForeignMemory() bool {
	return self != nil && 0 < self.memoryWaiters.Load() && !self.holdsMemory()
}

func newDohServerEvidence() *dohServerEvidence {
	return &dohServerEvidence{
		respondedAt: map[string]time.Time{},
		failedAt:    map[string]time.Time{},
	}
}

func (self *dohServerEvidence) record(dohUrl string, responded bool) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if responded {
		self.respondedAt[dohUrl] = time.Now()
		delete(self.failedAt, dohUrl)
	} else {
		self.failedAt[dohUrl] = time.Now()
	}
}

func (self *dohServerEvidence) anyRespondedSince(dohUrls []string, startTime time.Time) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(dohUrls, func(dohUrl string) bool {
		respondedAt, ok := self.respondedAt[dohUrl]
		return ok && !respondedAt.Before(startTime)
	})
}

func (self *dohServerEvidence) allFailing(dohUrls []string) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !slices.ContainsFunc(dohUrls, func(dohUrl string) bool {
		failedAt, ok := self.failedAt[dohUrl]
		return !ok || dohPrimaryDownExpiration <= time.Since(failedAt)
	})
}

func (self *dohServerEvidence) clear() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.respondedAt)
	clear(self.failedAt)
}

// dohFanOut is what one fan-out did, for dohClient.exhausted.
type dohFanOut struct {
	startTime time.Time
	// the servers of the tier, and how many of them the fan-out may ask
	// (DohSettings.MaxServersPerQuery)
	dohUrls     []string
	serverCount int
	// the requests of the fan-out, and those launched
	requestCount int
	launched     atomic.Int64
	// a launch had to wait for a request slot or for memory
	waited atomic.Bool
}

// exhausted reports that the servers of a fan-out that ended with no response
// are down. Every one of them was asked, or requests that got no response held
// the slots until the deadline.
//
// A wait on a memory target that others hold does not count: a lookup that
// launched nothing behind it asked no server.
//
// A lookup that waited for a slot had less time, so it says nothing when one of
// the servers responded to another lookup meanwhile. A fan-out that may ask only
// some of the servers says nothing about the others, so each of those must have
// failed its own last request. A caller that gave up early says nothing.
func (self *dohClient) exhausted(ctx context.Context, fanOut *dohFanOut, responded bool, deadline bool) bool {
	if responded || errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	starved := deadline && fanOut.waited.Load()
	if int(fanOut.launched.Load()) < fanOut.requestCount && !starved {
		return false
	}
	if starved && self.evidence.anyRespondedSince(fanOut.dohUrls, fanOut.startTime) {
		return false
	}
	return len(fanOut.dohUrls) <= fanOut.serverCount || self.evidence.allFailing(fanOut.dohUrls)
}
