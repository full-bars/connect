package connect

// net_ech.go — encrypted client hello (ECH) on the dials to the platform's
// own edge names (ECH.md).
//
// An EchConfigStore holds one space's edge config list. Its dials learn about
// ECH per egress: the direct path, and each proxy (`ProxySettings.Key`), taken
// as an EchEgress (`EchConfigStore.Egress`). A dial goes through an egress, so
// one egress's failures never turn ECH off on another. A strategy whose
// settings carry a store (ClientStrategySettings.EchConfigStore) dials from its
// normal and resilient dialers, and the platform's QUIC dials (the h3
// transport and the alt api dialers) offer ECH, each on the egress of its
// ConnectSettings.ProxySettings. Without a store, for a
// name that is not an edge name, without a config list, or where ECH counts as
// blocked on the egress, every dial is what it was before the store existed.
//
// The dial order with a config list (`EchEgress.dialTls`):
//   - the dial offers ECH: the outer hello carries the config's public name
//     and the edge name travels encrypted;
//   - an edge that rejects ECH with retry configs (its keys rotated) is
//     dialed once more with them, which also replaces the stored list;
//   - a second rejection, or a failed handshake, fails the dial, and the
//     caller's race moves on to its other dialers;
//   - an edge that rejects ECH with no retry configs has no ECH keys, and
//     says so authenticated by its certificate for the public name: the list
//     is cleared and this dial and the later ones go without ECH, as before.
//
// How "ECH works here" is learned: an accepted handshake resets the egress's
// failure count. A failed handshake after its tcp connect succeeded counts
// against the egress on the current network; a connect failure and a canceled
// dial do not, since neither says anything about ECH. Once
// `EchSettings.BlockedFailureCount` failures run without an acceptance between
// them, ECH counts as blocked on that egress: its dials go without ECH, WITH
// THE EDGE NAME IN THE CLEAR, until `EchSettings.BlockedTimeout` passes or the
// network changes (`AddNetworkChangeListener`). That is a choice of
// availability over hiding the name. QUIC outcomes never count: a network may
// filter udp whatever its hellos carry.
//
// The config list is shared by every egress. It changes only on the edge's
// authenticated word (`EchConfigSourceEdge`): the `X-UR-Ech-Config-List`
// header of a verified response from an edge name (`observeResponse`), and a
// rejection's retry configs, which the edge's certificate for the public name
// authenticates, so a proxy cannot forge one. A list built into the app
// (`EchConfigSourceBundle`) never replaces one the edge sent, nor the edge's
// word that it has none. The owner persists the store's state (`State`,
// `RestoreState`, `AddChangeListener`).
//
// Safe for concurrent use.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// The response header in which the edge sends the config list it accepts:
// the ECHConfigList in standard base64.
const EchConfigListHeader = "X-UR-Ech-Config-List"

// Where a config list came from.
type EchConfigSource string

const (
	// built into the app
	EchConfigSourceBundle EchConfigSource = "bundle"
	// sent by the edge: a verified response's header, or a rejection's retry
	// configs
	EchConfigSourceEdge EchConfigSource = "edge"
)

// The precedence of a source: a list from a lower source never replaces one
// from a higher source.
func (self EchConfigSource) rank() int {
	switch self {
	case EchConfigSourceEdge:
		return 2
	case EchConfigSourceBundle:
		return 1
	default:
		return 0
	}
}

func DefaultEchSettings() *EchSettings {
	return &EchSettings{
		BlockedFailureCount: 3,
		BlockedTimeout:      1 * time.Hour,
	}
}

type EchSettings struct {
	// Log, when set, is used by the store. nil resolves to `DefaultLogger()`.
	Log Logger
	// The failed ECH handshakes on one egress and network, each after its tcp connect
	// succeeded and with no accepted handshake between them, after which ECH
	// counts as blocked there. Three: one round of the strategy's race fails
	// every normal and resilient dialer at once where a censor blocks ECH,
	// while a single lost handshake does not move a network off ECH.
	// Non-positive never judges a network blocked.
	BlockedFailureCount int
	// How long a network judged blocked is dialed without ECH before ECH is
	// tried there again; a network change ends it sooner. An hour bounds how
	// long a network misjudged by a passing failure exposes the edge names,
	// and how often a network that blocks ECH pays a failed round to learn it
	// again. Non-positive keeps the judgment until the network changes.
	BlockedTimeout time.Duration
}

// What a store holds, as its owner persists it.
type EchConfigState struct {
	// empty for none; with source edge, the edge's word that it has no ECH
	ConfigList []byte          `json:"config_list,omitempty"`
	Source     EchConfigSource `json:"source,omitempty"`
	UpdateTime time.Time       `json:"update_time,omitempty"`
}

// Counts of what a store's dials did, since it was made.
type EchStats struct {
	// handshakes the edge accepted with ECH, over tcp and quic
	AcceptedCount uint64
	// rejections whose retry configs were taken
	RetryCount uint64
	// rejections whose retry configs could not be used, or a second rejection
	RejectedCount uint64
	// rejections with no retry configs: the edge has no ECH keys
	NoEchCount uint64
	// failed ECH handshakes after a tcp connect
	FailureCount uint64
	// times an egress was judged blocked
	BlockedCount uint64
	// dials to an edge name without ECH while a config list was held, because
	// ECH counted as blocked on the egress
	PlainCount uint64
	// config lists taken, from any source
	UpdateCount uint64
}

type EchConfigStore struct {
	settings *EchSettings
	log      Logger
	// the edge names, normalized: the names the config list is for
	edgeHosts map[string]bool
	// the clock the blocked judgment reads; time.Now outside tests
	now func() time.Time

	changeCallbacks *CallbackList[func()]

	stateLock sync.Mutex
	state     EchConfigState
	// advances on every network change, so an outcome planned on an earlier
	// network counts for nothing
	networkGeneration uint64
	// what each egress learned on the current network, by egress key. Only an
	// egress with a failure since its last acceptance has an entry.
	egressStates map[string]*echEgressState
	stats        EchStats
}

// One egress's failures and judgment on the current network.
type echEgressState struct {
	failureCount int
	blocked      bool
	blockedUntil time.Time
}

// The most egresses the store remembers failures of. Proxy lists churn, so
// entries of proxies that left are bounded rather than kept for good.
const echEgressMaxCount = 4096

// The direct path's egress key. A proxy's key carries a prefix, so no proxy
// address can spell it.
const echDirectEgressKey = ""

// EchEgress is one path's view of a store: the store's config list, with the
// path's own failure count and blocked judgment. Only an egress dials, so a
// judgment cannot be shared between paths by accident. A nil EchEgress dials
// as before the store existed.
type EchEgress struct {
	store *EchConfigStore
	key   string
	// for log lines: never a proxy credential
	label string
}

// The egress of dials through proxySettings, the direct path when it is nil.
// A proxy is identified as everywhere else, by ProxySettings.Key: its address
// and user. A nil store has no egress.
func (self *EchConfigStore) Egress(proxySettings *ProxySettings) *EchEgress {
	if self == nil {
		return nil
	}
	if proxySettings == nil {
		return &EchEgress{store: self, key: echDirectEgressKey, label: "direct"}
	}
	return &EchEgress{
		store: self,
		key:   "proxy|" + proxySettings.Key(),
		label: fmt.Sprintf("proxy[%d] (%s)", proxySettings.Index, proxySettings.Address),
	}
}

// A store for the edge names edgeHosts, with no config list. It follows the
// process's network changes until ctx is done.
func NewEchConfigStore(ctx context.Context, edgeHosts []string, settings *EchSettings) *EchConfigStore {
	normalizedEdgeHosts := map[string]bool{}
	for _, edgeHost := range edgeHosts {
		if edgeHost = normalizeEchHost(edgeHost); edgeHost != "" {
			normalizedEdgeHosts[edgeHost] = true
		}
	}
	store := &EchConfigStore{
		settings:        settings,
		log:             loggerOrDefault(settings.Log),
		edgeHosts:       normalizedEdgeHosts,
		now:             time.Now,
		changeCallbacks: NewCallbackList[func()](),
		egressStates:    map[string]*echEgressState{},
	}
	unsubNetworkChange := AddNetworkChangeListener(store.networkChanged)
	context.AfterFunc(ctx, unsubNetworkChange)
	return store
}

// A host as the store compares it: lowercase, without a trailing dot or a
// port's brackets.
func normalizeEchHost(host string) string {
	return NormalizeExtenderNetworkHost(host)
}

// Whether host is one of the store's edge names.
func (self *EchConfigStore) EdgeHost(host string) bool {
	if self == nil {
		return false
	}
	return self.edgeHosts[normalizeEchHost(host)]
}

// Takes configList from source when no list from a higher source is held,
// and reports whether the held list changed. The list must parse with a
// usable config (ParseEchConfigList).
func (self *EchConfigStore) SetConfigList(configList []byte, source EchConfigSource) (bool, error) {
	if _, err := ParseEchConfigList(configList); err != nil {
		return false, err
	}
	return self.setState(EchConfigState{
		ConfigList: slices.Clone(configList),
		Source:     source,
	}), nil
}

// Restores a persisted state before any dial. An unusable list restores as
// none. The update time is kept.
func (self *EchConfigStore) RestoreState(state EchConfigState) {
	if len(state.ConfigList) != 0 {
		if _, err := ParseEchConfigList(state.ConfigList); err != nil {
			self.log.Infof("[ech]stored config list dropped: %s\n", err)
			return
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.state = EchConfigState{
			ConfigList: slices.Clone(state.ConfigList),
			Source:     state.Source,
			UpdateTime: state.UpdateTime,
		}
	}()
}

// Replaces the held state with state unless the held one is from a higher
// source, stamped now, and reports whether the list or its source changed.
// Change callbacks run after the lock is released.
func (self *EchConfigStore) setState(state EchConfigState) bool {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if state.Source.rank() < self.state.Source.rank() {
			return false
		}
		if state.Source == self.state.Source && slices.Equal(state.ConfigList, self.state.ConfigList) {
			return false
		}
		state.UpdateTime = self.now()
		self.state = state
		self.stats.UpdateCount += 1
		return true
	}()
	if changed {
		for _, callback := range self.changeCallbacks.Get() {
			HandleError(callback)
		}
	}
	return changed
}

// The held state, a copy.
func (self *EchConfigStore) State() EchConfigState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.state
	state.ConfigList = slices.Clone(state.ConfigList)
	return state
}

// Calls callback, on the goroutine that made the change, each time the held
// list or its source changes. The returned function removes it.
func (self *EchConfigStore) AddChangeListener(callback func()) func() {
	callbackId := self.changeCallbacks.Add(callback)
	return func() {
		self.changeCallbacks.Remove(callbackId)
	}
}

// The counts so far.
func (self *EchConfigStore) Stats() EchStats {
	if self == nil {
		return EchStats{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stats
}

// A network change: the next dials learn ECH on the new network from the
// start.
func (self *EchConfigStore) networkChanged() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.networkGeneration += 1
	clear(self.egressStates)
}

// One planned ECH dial: the list it offers, and the network and egress it was
// planned on.
type echDialPlan struct {
	configList []byte
	generation uint64
	egress     *EchEgress
}

// The ECH dial to host from this egress, or false when the dial goes as it did
// before the store existed: host is not an edge name, no list is held, or ECH
// counts as blocked on the egress.
func (self *EchEgress) plan(host string) (*echDialPlan, bool) {
	if self == nil || !self.store.EdgeHost(host) {
		return nil, false
	}
	store := self.store
	store.stateLock.Lock()
	defer store.stateLock.Unlock()
	if len(store.state.ConfigList) == 0 {
		return nil, false
	}
	if egressState := store.egressStates[self.key]; egressState != nil && egressState.blocked {
		if store.settings.BlockedTimeout <= 0 || store.now().Before(egressState.blockedUntil) {
			store.stats.PlainCount += 1
			return nil, false
		}
		// the judgment lapsed: ECH is tried here again
		delete(store.egressStates, self.key)
	}
	return &echDialPlan{
		configList: store.state.ConfigList,
		generation: store.networkGeneration,
		egress:     self,
	}, true
}

// An accepted handshake over tcp: ECH works on the plan's egress and network.
func (self *EchConfigStore) noteAccepted(plan *echDialPlan) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stats.AcceptedCount += 1
	if plan.generation == self.networkGeneration {
		if egressState := self.egressStates[plan.egress.key]; egressState != nil && !egressState.blocked {
			delete(self.egressStates, plan.egress.key)
		}
	}
}

// An accepted handshake over quic, which counts nothing about the egress.
func (self *EchConfigStore) noteQuicAccepted() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stats.AcceptedCount += 1
}

// A rejection's retry configs: the edge's current list, which replaces the
// held one. False when they are not a usable list.
func (self *EchConfigStore) noteRetry(retryConfigList []byte) ([]byte, bool) {
	if _, err := ParseEchConfigList(retryConfigList); err != nil {
		self.log.Infof("[ech]retry configs unusable: %s\n", err)
		return nil, false
	}
	retryConfigList = slices.Clone(retryConfigList)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stats.RetryCount += 1
	}()
	self.setState(EchConfigState{
		ConfigList: retryConfigList,
		Source:     EchConfigSourceEdge,
	})
	return retryConfigList, true
}

// A rejection that could not be retried.
func (self *EchConfigStore) noteRejected() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stats.RejectedCount += 1
}

// A rejection with no retry configs, authenticated by the edge's certificate
// for the public name: the edge has no ECH keys. The list is cleared, as the
// edge's word, so a bundled list does not bring it back.
func (self *EchConfigStore) noteNoEch() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stats.NoEchCount += 1
	}()
	if self.setState(EchConfigState{Source: EchConfigSourceEdge}) {
		self.log.Infof("[ech]the edge rejected ech with no retry configs: dialing without ech\n")
	}
}

// A failed ECH handshake after its tcp connect succeeded.
func (self *EchConfigStore) noteFailure(plan *echDialPlan) {
	blocked := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stats.FailureCount += 1
		if plan.generation != self.networkGeneration {
			return
		}
		egressState := self.egressStates[plan.egress.key]
		if egressState == nil {
			self.makeEgressRoomWithLock()
			egressState = &echEgressState{}
			self.egressStates[plan.egress.key] = egressState
		}
		if egressState.blocked {
			return
		}
		egressState.failureCount += 1
		if 0 < self.settings.BlockedFailureCount && self.settings.BlockedFailureCount <= egressState.failureCount {
			egressState.blocked = true
			egressState.blockedUntil = self.now().Add(self.settings.BlockedTimeout)
			egressState.failureCount = 0
			self.stats.BlockedCount += 1
			blocked = true
		}
	}()
	if blocked {
		self.log.Infof("[ech]ech counts as blocked on this network after %d failed handshakes: dialing without ech for %s or until the network changes (%s)\n", self.settings.BlockedFailureCount, self.settings.BlockedTimeout, plan.egress.label)
	}
}

// Drops one egress's entry when the map is full: one that is not blocked if
// there is one, since losing a count costs less than losing a judgment.
func (self *EchConfigStore) makeEgressRoomWithLock() {
	if len(self.egressStates) < echEgressMaxCount {
		return
	}
	dropKey := ""
	for key, egressState := range self.egressStates {
		dropKey = key
		if !egressState.blocked {
			break
		}
	}
	delete(self.egressStates, dropKey)
}

// One tls dial whose handshake offers echConfigList, or none when it is nil.
// handshakeStarted, set only when echConfigList is, is set once the tcp
// connect succeeded and the handshake began.
type echTlsDialFunction func(ctx context.Context, echConfigList []byte, handshakeStarted *atomic.Bool) (net.Conn, error)

// Runs one tls dial of serverName through dial, with ECH where the store
// plans it on this egress, in the dial order of the file header. A nil egress
// dials as before.
func (self *EchEgress) dialTls(ctx context.Context, serverName string, dial echTlsDialFunction) (net.Conn, error) {
	plan, ok := self.plan(serverName)
	if !ok {
		return dial(ctx, nil, nil)
	}
	configList := plan.configList
	retried := false
	for {
		var handshakeStarted atomic.Bool
		conn, err := dial(ctx, configList, &handshakeStarted)
		if err == nil {
			self.store.noteAccepted(plan)
			return conn, nil
		}
		var rejection *tls.ECHRejectionError
		if errors.As(err, &rejection) {
			if len(rejection.RetryConfigList) == 0 {
				self.store.noteNoEch()
				return dial(ctx, nil, nil)
			}
			if !retried {
				if retryConfigList, ok := self.store.noteRetry(rejection.RetryConfigList); ok {
					configList = retryConfigList
					retried = true
					continue
				}
			}
			self.store.noteRejected()
			return nil, err
		}
		if handshakeStarted.Load() && ctx.Err() == nil {
			self.store.noteFailure(plan)
		}
		return nil, err
	}
}

// The handshake of an ECH dial: Go's hello, which carries the config list
// (the Chrome hello carries none, net_tls_hello.go), with tls 1.3 required.
// config is the dial's own clone, its server name the edge name. On error
// the tls connection is closed, and with it conn.
func echClientHandshake(ctx context.Context, conn net.Conn, config *tls.Config, echConfigList []byte) (net.Conn, error) {
	config.EncryptedClientHelloConfigList = echConfigList
	if config.MinVersion < tls.VersionTLS13 {
		config.MinVersion = tls.VersionTLS13
	}
	tlsConn := tls.Client(conn, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		tlsConn.Close()
		return nil, err
	}
	if !tlsConn.ConnectionState().ECHAccepted {
		// crypto/tls fails a handshake whose ECH was rejected; kept so a
		// change there can never let the edge name out unencrypted unseen
		tlsConn.Close()
		return nil, errEchNotAccepted
	}
	return tlsConn, nil
}

var errEchNotAccepted = errors.New("ech: the handshake completed without ech")

// The tls config of one quic dial to config.ServerName: config itself when
// the egress plans no ECH dial, or a clone that offers the config list. The
// returned function takes the dial's outcome, nil for an established
// connection, and keeps what it says about the edge's keys: the retry
// configs of a rejection, which the next dial offers, or the edge's word
// that it has no ECH. A nil egress returns config and a function that does
// nothing.
func (self *EchEgress) quicTlsConfig(config *tls.Config) (*tls.Config, func(error)) {
	if config == nil {
		return config, func(error) {}
	}
	plan, ok := self.plan(config.ServerName)
	if !ok {
		return config, func(error) {}
	}
	echConfig := config.Clone()
	echConfig.EncryptedClientHelloConfigList = plan.configList
	if echConfig.MinVersion < tls.VersionTLS13 {
		echConfig.MinVersion = tls.VersionTLS13
	}
	return echConfig, func(err error) {
		if err == nil {
			self.store.noteQuicAccepted()
			return
		}
		var rejection *tls.ECHRejectionError
		if !errors.As(err, &rejection) {
			// a failed quic dial says nothing about ECH on the network
			return
		}
		if len(rejection.RetryConfigList) == 0 {
			self.store.noteNoEch()
			return
		}
		if _, ok := self.store.noteRetry(rejection.RetryConfigList); !ok {
			self.store.noteRejected()
		}
	}
}

// The strategy's ECH store (ClientStrategySettings.EchConfigStore), nil
// without one.
func (self *ClientStrategy) EchConfigStore() *EchConfigStore {
	return self.settings.EchConfigStore
}

// The strategy's egress of its ECH store: its proxy, or the direct path. Nil
// without a store.
func (self *ClientStrategy) echEgress() *EchEgress {
	return self.settings.EchConfigStore.Egress(self.settings.ProxySettings)
}

// Keeps the config list one attempt's response carries, as the store takes
// it (EchConfigStore.observeResponse). A failed attempt carries none.
func (self *ClientStrategy) observeEchConfigList(response *http.Response, err error) {
	if err != nil {
		return
	}
	self.settings.EchConfigStore.observeResponse(response)
}

// Takes the config list a verified response from an edge name carries in
// `EchConfigListHeader`. A response that is not from an edge name, whose tls
// chain did not verify, or that carries no usable list, changes nothing; a
// response without the header says nothing either way.
func (self *EchConfigStore) observeResponse(response *http.Response) {
	if self == nil || response == nil || response.Request == nil || response.Request.URL == nil {
		return
	}
	if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		return
	}
	if !self.EdgeHost(response.Request.URL.Hostname()) {
		return
	}
	encodedConfigList := response.Header.Get(EchConfigListHeader)
	if encodedConfigList == "" {
		return
	}
	configList, err := DecodeEchConfigList(encodedConfigList)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[ech]edge config list unusable: %s\n", err)
		}
		return
	}
	if _, err := self.SetConfigList(configList, EchConfigSourceEdge); err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[ech]edge config list unusable: %s\n", err)
		}
	}
}
