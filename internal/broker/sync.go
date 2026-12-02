package broker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"slices"

	"github.com/Busnes-app/kyguard-server/internal/brokerproto"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto/canonical"
)

func (m *Machine) alert(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	log.Printf("[BROKER] ALERT: %s", msg)
	if m.Alerts != nil {
		m.Alerts(msg)
	}
}

// Sync takes the Control Plane's state for the pool and accepts only what verifies (§3.7):
// manifests by the epoch rules, descriptors by the digest their policy pins, and chains that
// extend the broker's own copy. Anything older or diverging is refused and alerted. Where
// the Control Plane is behind, as after a restore, the broker uploads its copy: manifests
// before the account list, then each account's chains.
func (m *Machine) Sync(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var accounts []pqcrypto.UUID
	var req brokerproto.SyncRequest
	listed := map[manifestKey]listedManifest{}
	uploaded := false
	for {
		s, err := m.CP.Sync(ctx, req)
		if err != nil {
			return err
		}
		for _, raw := range s.Manifests {
			if o, d, err := pqcrypto.DecodeManifest(raw); err == nil {
				h := pqcrypto.HeaderOf(o)
				k := manifestKey{h.Type, h.Scope.ID}
				if h.Epoch < listed[k].epoch {
					// The Control Plane lists each scope's epochs in rising order; an older
					// one after a newer one is a rollback.
					m.alert("refused %s manifest from the Control Plane: %v", h.Type, pqcrypto.ErrRollback)
					continue
				}
				listed[k] = listedManifest{h.Epoch, slices.Contains(s.PendingPolicies, d.Hex())}
				if rec := m.Trust.Lookup(h.Type, h.Scope.ID); rec != nil && h.Epoch < rec.Epoch {
					continue // history the broker has moved past; uploadManifests sends what is missing
				}
			}
			if err := m.acceptManifest(raw); err != nil {
				return err
			}
		}
		if len(s.Manifests) == 0 && !uploaded {
			uploaded = true
			sent, err := m.uploadManifests(ctx, listed)
			if err != nil {
				return err
			}
			if sent {
				continue // read this page again: the uploads may place accounts in the pool
			}
		}
		accounts = append(accounts, s.Accounts...)
		if s.Done {
			break
		}
		if len(s.Manifests) == 0 && s.AccountsNext <= req.AccountsAfter {
			return errors.New("broker: sync page with no progress")
		}
		req.ManifestsAfter += len(s.Manifests)
		if len(s.Manifests) == 0 {
			req.AccountsAfter = s.AccountsNext
		}
	}
	var errs []error
	for _, id := range accounts {
		if err := m.syncOne(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

type manifestKey struct {
	typ   string
	scope pqcrypto.UUID
}

type listedManifest struct {
	epoch   pqcrypto.Counter
	pending bool
}

// uploadManifests replays missing history in acceptance order, then account sync can
// reconcile under the correct policy. An owning broker also retries a staged policy.
func (m *Machine) uploadManifests(ctx context.Context, listed map[manifestKey]listedManifest) (bool, error) {
	var batches []brokerproto.ManifestsRequest
	var req brokerproto.ManifestsRequest
	budget := brokerproto.SyncBudget
	for _, rec := range m.Trust.Records() {
		if rec.Epoch == 1 && (rec.Type == pqcrypto.TypeCustodianSet || rec.Type == pqcrypto.TypeRecoveryKey) {
			continue // the bundle's own, which the Control Plane holds as the broker does
		}
		known := listed[manifestKey{rec.Type, rec.ScopeID}]
		p, isPolicy := rec.Manifest.(*pqcrypto.PolicyManifest)
		if known.epoch >= rec.Epoch {
			if known.epoch != rec.Epoch || !known.pending || !isPolicy {
				continue
			}
			pool := m.Trust.Pool(p.PoolID)
			if pool == nil || pool.Active() == nil || pool.Active().BrokerID != m.ID {
				continue
			}
		}
		var desc []byte
		if isPolicy {
			desc = m.J.Descriptor(p.TargetDescriptorDigest)
		}
		size := encodedLen(rec.Canonical) + encodedLen(desc)
		if size > budget && len(req.Manifests) > 0 {
			batches, req, budget = append(batches, req), brokerproto.ManifestsRequest{}, brokerproto.SyncBudget
		}
		budget -= size
		req.Manifests = append(req.Manifests, rec.Canonical)
		if desc != nil {
			req.Descriptors = append(req.Descriptors, desc)
		}
	}
	if len(req.Manifests) > 0 {
		batches = append(batches, req)
	}
	for _, b := range batches {
		if err := m.CP.Manifests(ctx, b); err != nil {
			m.alert("the Control Plane refused manifests it is missing: %v", err)
			return false, err
		}
	}
	if len(batches) > 0 {
		m.alert("the Control Plane is behind the broker's manifests (%v); uploaded what it lacks", pqcrypto.ErrRollback)
	}
	return len(batches) > 0, nil
}

// encodedLen is the base64url size of b plus JSON framing.
func encodedLen(b []byte) int { return (len(b)+2)/3*4 + 8 }

// cpView is what one account's sync showed of the Control Plane's copy.
type cpView struct {
	held             bool                         // a restore holds the account until it is reconciled
	current, highest pqcrypto.Counter             // its current envelope's version and its version counter
	returned         map[pqcrypto.UUID]chainState // each envelope it sent
}

// chainState is how a Control Plane chain compares with the broker's copy.
type chainState int

const (
	chainSame    chainState = iota + 1 // held as the broker holds it, or adopted
	chainBehind                        // a strict prefix of the broker's copy
	chainRefused                       // diverging or failing verification
)

// syncOne pulls one account's state page by page until the Control Plane has no more, then
// reconciles the Control Plane if it is behind or holds the account.
func (m *Machine) syncOne(ctx context.Context, id pqcrypto.UUID) error {
	a, err := m.J.Account(id)
	if err != nil {
		return err
	}
	seen := a.HighestVersion
	after, from := a.HighestCopied(), pqcrypto.Counter(0)
	cp := &cpView{returned: map[pqcrypto.UUID]chainState{}}
	for {
		st, err := m.CP.SyncAccount(ctx, id, after, from)
		if err != nil {
			return err
		}
		if st.AccountID != id {
			return errors.New("broker: sync returned another account")
		}
		if from == 0 {
			cp.held, cp.current, cp.highest = st.Reconcile, st.CurrentVersion, st.HighestVersion
		}
		managed, err := m.syncAccount(ctx, *st, cp)
		if err != nil || !managed {
			return err
		}
		if !st.More {
			return m.reconcile(ctx, id, cp, seen)
		}
		next := from
		for _, c := range st.Chains {
			next = max(next, versionOf(c.Envelope))
		}
		if next == from {
			return errors.New("broker: sync page with no progress")
		}
		from = next
	}
}

func (m *Machine) acceptManifest(raw []byte) error {
	if deferred, err := m.deferPolicy(raw); deferred || err != nil {
		return err
	}
	before := len(m.Trust.Records())
	rec, err := m.Trust.Accept(raw)
	if err != nil {
		typ, _ := pqcrypto.PeekType(raw)
		m.alert("refused %s manifest from the Control Plane: %v", typ, err)
		return nil
	}
	if len(m.Trust.Records()) == before {
		return nil
	}
	err = m.hook("append_manifest") // a test stands a failed write in here
	if err == nil {
		err = m.J.AppendManifest(rec.Canonical)
	}
	if err != nil {
		// Trust already holds the manifest: rebuild it from the journal, so the next sync
		// accepts and persists it again (Guide on #11, "Lost manifest").
		if tr, terr := m.J.Trust(); terr == nil {
			m.Trust = tr
		}
		return err
	}
	if rec.Type == pqcrypto.TypePolicy {
		a, err := m.J.Account(rec.ScopeID)
		if err != nil {
			return err
		}
		// A new policy epoch moves the schedule floor and lifts the three-refusal stop; the
		// minimum-age deadline and next attempt time carry over (§3.4, §4.4).
		a.PolicyEpoch, a.PolicyPersistedAt, a.Refusals = rec.Epoch, m.now(), 0
		if a.HealthReason == ReasonBelowMinAge {
			setHealth(a, "", "")
		}
		return m.J.Save(a)
	}
	return nil
}

// deferPolicy holds back a verified policy that changes the target descriptor of an account
// with an open lease (§3.3): the lease's cleanup stays at the descriptor it opened under.
// Only the highest such epoch is kept; applyDeferred accepts it once the lease closes.
func (m *Machine) deferPolicy(raw []byte) (bool, error) {
	if typ, _ := pqcrypto.PeekType(raw); typ != pqcrypto.TypePolicy {
		return false, nil
	}
	var p pqcrypto.PolicyManifest
	if _, err := canonical.Decode(raw, &p); err != nil {
		return false, nil // Accept refuses it and alerts
	}
	a, err := m.J.Account(p.Scope.ID)
	if err != nil {
		return false, err
	}
	if !a.Lease.Open() || p.TargetDescriptorDigest == a.Lease.TargetDescriptorDigest {
		return false, nil
	}
	if err := m.Trust.Check(raw); err != nil {
		return false, nil // Accept refuses it and alerts
	}
	if len(a.DeferredPolicy) > 0 {
		var held pqcrypto.PolicyManifest
		if _, err := canonical.Decode(a.DeferredPolicy, &held); err == nil && held.Epoch >= p.Epoch {
			return true, nil // already held, or superseded by the held one
		}
	}
	a.DeferredPolicy = raw
	m.alert("policy epoch %s for %s deferred: it changes the target while lease %s is open", p.Epoch, a.ID, a.Lease.RequestID)
	return true, m.J.Save(a)
}

// applyDeferred accepts the deferred policy once no lease is open. It is cleared first: the
// Control Plane re-sends it on every sync, so a crash in between loses nothing. a is
// reloaded, since accepting a policy moves the schedule floor.
func (m *Machine) applyDeferred(a *Account) error {
	if len(a.DeferredPolicy) == 0 || a.Lease.Open() {
		return nil
	}
	raw := a.DeferredPolicy
	a.DeferredPolicy = nil
	if err := m.J.Save(a); err != nil {
		return err
	}
	if m.Trust.Check(raw) == nil { // a later policy may have superseded it
		if err := m.acceptManifest(raw); err != nil {
			return err
		}
	}
	b, err := m.J.Account(a.ID)
	if err != nil {
		return err
	}
	*a = *b
	return nil
}

// syncAccount takes one page of an account's state into the journal and records in cp how
// the Control Plane's copy compares. It reports false for an account the broker does not
// manage.
func (m *Machine) syncAccount(ctx context.Context, st brokerproto.AccountState, cp *cpView) (bool, error) {
	p, _ := m.Trust.Policy(st.AccountID)
	if p == nil || p.AccountKind != pqcrypto.KindManaged {
		return false, nil
	}
	if len(st.Descriptor) > 0 {
		td, d, err := pqcrypto.DecodeTargetDescriptor(st.Descriptor)
		if err != nil || d.Hex() != p.TargetDescriptorDigest || td.AccountID != st.AccountID || td.DeploymentID != m.Trust.DeploymentID() {
			m.alert("refused a target descriptor for %s that its policy does not pin", st.AccountID)
		} else if err := m.J.PutDescriptor(d.Hex(), st.Descriptor); err != nil {
			return true, err
		}
	}
	a, err := m.J.Account(st.AccountID)
	if err != nil {
		return true, err
	}
	changed := false
	for _, c := range st.Chains {
		id := envelopeID(c.Envelope)
		ok, err := m.adoptChain(a, c)
		switch {
		case errors.Is(err, errBehind):
			cp.returned[id] = chainBehind
		case err != nil:
			cp.returned[id] = chainRefused
		default:
			cp.returned[id] = chainSame
		}
		if err != nil {
			m.alert("refused a receipt chain for %s: %v", st.AccountID, err)
			continue
		}
		changed = changed || ok
	}
	if st.HighestVersion > a.HighestVersion {
		a.HighestVersion, changed = st.HighestVersion, true
	}
	if changed {
		return true, m.J.Save(a)
	}
	return true, nil
}

// errBehind is a Control Plane chain that is a strict prefix of the broker's copy: refused
// and alerted like any older chain, then reconciled from the broker's copy.
var errBehind = fmt.Errorf("%w: the Control Plane's copy is behind the broker's", pqcrypto.ErrChain)

// adoptChain merges one Control Plane chain into the broker's copy: a new envelope is taken
// whole once it verifies; a known one only if the Control Plane's receipts extend the
// broker's. It reports whether the copy changed.
func (m *Machine) adoptChain(a *Account, c brokerproto.ChainState) (bool, error) {
	v, err := m.Trust.VerifyEnvelope(c.Envelope, pqcrypto.EnvelopeContext{})
	if err != nil {
		return false, err
	}
	if v.Scope.ID != a.ID {
		return false, pqcrypto.ErrHeader
	}
	ch := pqcrypto.NewChain(v)
	for _, r := range c.Receipts {
		if _, err := m.Trust.Append(ch, r, pqcrypto.ReceiptContext{}); err != nil {
			return false, err
		}
	}
	if v.SecretVersion > a.HighestVersion {
		a.HighestVersion = v.SecretVersion
	}
	for i, local := range a.Chains {
		if !slices.Equal(local.Envelope, c.Envelope) {
			lv, err := m.Trust.VerifyEnvelope(local.Envelope, pqcrypto.EnvelopeContext{})
			if err == nil && lv.EnvelopeID == v.EnvelopeID {
				return false, pqcrypto.ErrChain // the same envelope ID with other bytes
			}
			continue
		}
		lc := pqcrypto.NewChain(v)
		for _, r := range local.Receipts {
			if _, err := m.Trust.Append(lc, r, pqcrypto.ReceiptContext{}); err != nil {
				return false, err
			}
		}
		if err := pqcrypto.ChainExtends(lc.Heads, ch.Heads); err != nil {
			if pqcrypto.ChainExtends(ch.Heads, lc.Heads) == nil {
				return false, errBehind
			}
			return false, err // diverging from the broker's copy
		}
		if len(ch.Heads) == len(lc.Heads) {
			return false, nil
		}
		a.Chains[i].Receipts = c.Receipts
		return true, nil
	}
	a.Chains = append(a.Chains, ChainCopy{Envelope: c.Envelope, Receipts: c.Receipts})
	return true, nil
}

// reconcile uploads the broker's chains the Control Plane lacks or holds shorter, with the
// receipts of a run or enrollment it has not acknowledged merged in: every chain it
// returned behind that copy, every chain above its current version it did not return, and
// every chain those pending receipts extend. They go in version order within SyncBudget per
// request; the last request carries the version high-water mark, health and open lease and
// lifts the hold (§3.7). Nothing is sent when the Control Plane is neither held nor behind.
func (m *Machine) reconcile(ctx context.Context, id pqcrypto.UUID, cp *cpView, seen pqcrypto.Counter) error {
	a, err := m.J.Account(id)
	if err != nil {
		return err
	}
	all, pending := withPending(a)
	var chains []ChainCopy
	for _, c := range all {
		eid := envelopeID(c.Envelope)
		state := cp.returned[eid]
		if state == chainBehind || (state == 0 && versionOf(c.Envelope) > cp.current) || (pending[eid] && state == chainSame) {
			chains = append(chains, c)
		}
	}
	if !cp.held && len(chains) == 0 && seen <= cp.highest {
		return nil
	}
	slices.SortFunc(chains, func(x, y ChainCopy) int { return cmp.Compare(versionOf(x.Envelope), versionOf(y.Envelope)) })
	req := brokerproto.ReconcileRequest{AccountID: id, Chains: []brokerproto.ChainState{}, HighestVersion: a.HighestVersion}
	budget := brokerproto.SyncBudget
	for _, c := range chains {
		size := encodedLen(c.Envelope)
		for _, r := range c.Receipts {
			size += encodedLen(r)
		}
		if size > budget && len(req.Chains) > 0 {
			if err := m.CP.Reconcile(ctx, req); err != nil {
				return err
			}
			req.Chains, budget = []brokerproto.ChainState{}, brokerproto.SyncBudget
		}
		budget -= size
		req.Chains = append(req.Chains, brokerproto.ChainState{Envelope: c.Envelope, Receipts: c.Receipts})
	}
	req.Done, req.Health, req.Reason = true, a.Health, a.HealthReason
	if a.Lease.Open() {
		req.Lease = a.Lease.RequestID
	}
	if err := m.CP.Reconcile(ctx, req); err != nil {
		return err
	}
	log.Printf("[BROKER] reconciled %s: uploaded %d chains the Control Plane lacked or held shorter", id, len(chains))
	return nil
}

// withPending returns a copy of the account's chains with the receipts of a run or an
// enrollment the Control Plane has not acknowledged merged in, as the copy holds them once it
// does, and the envelopes those receipts touch.
func withPending(a *Account) ([]ChainCopy, map[pqcrypto.UUID]bool) {
	b := &Account{Chains: make([]ChainCopy, len(a.Chains))}
	for i, c := range a.Chains {
		b.Chains[i] = ChainCopy{Envelope: c.Envelope, Receipts: slices.Clone(c.Receipts)}
	}
	pending := map[pqcrypto.UUID]bool{}
	merge := func(env pqcrypto.B64, receipts []pqcrypto.B64) {
		if id := envelopeID(env); !slices.ContainsFunc(b.Chains, func(c ChainCopy) bool { return envelopeID(c.Envelope) == id }) {
			b.Chains = append(b.Chains, ChainCopy{Envelope: env, Receipts: []pqcrypto.B64{}})
		}
		for _, raw := range receipts {
			id := envelopeID(raw) // a receipt names its envelope as envelope_id
			addReceipt(b, id, raw)
			pending[id] = true
		}
	}
	if r := a.Run; r != nil && !r.Sent && len(r.Receipts) > 0 {
		merge(r.NewEnvelope, r.Receipts)
	}
	if e := a.Enrollment; e != nil && !e.Sent && len(e.Receipts) > 0 {
		merge(e.Candidate, e.Receipts)
	}
	return b.Chains, pending
}
