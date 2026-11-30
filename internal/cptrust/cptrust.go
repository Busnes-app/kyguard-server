// Package cptrust is the Control Plane's verified view of the Custodian-signed manifests
// (spec §3.2, §3.7): the imported bundle plus every manifest accepted in order, persisted
// in trust_manifests and replayed through pqcrypto.Trust. It holds no signing key; a
// manifest is admitted only if its signatures verify against the pinned bundle.
package cptrust

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"

	"github.com/Busnes-app/kyguard-server/internal/pqcrypto"
	"github.com/Busnes-app/kyguard-server/internal/store"
)

// ErrNoBundle means the operator has not imported the bootstrap bundle yet.
var ErrNoBundle = errors.New("cptrust: bootstrap bundle not imported")

// MaxManifest is the largest manifest Submit accepts, so that any one stored manifest fits
// a broker channel frame (decision 61).
const MaxManifest = 512 << 10

// ErrTooLarge refuses a manifest over MaxManifest.
var ErrTooLarge = errors.New("cptrust: manifest too large")

// Trust caches the replayed state and catches up from the database before every use, so
// replicas that accepted manifests are seen without a restart.
type Trust struct {
	st         store.Store
	mu         sync.Mutex
	tr         *pqcrypto.Trust
	seq        int64
	hasPending bool
}

// New returns a Trust over st; it loads lazily.
func New(st store.Store) *Trust { return &Trust{st: st} }

// catchUp loads the bundle if needed and replays manifests appended since the last read.
// Caller holds mu.
func (c *Trust) catchUp(ctx context.Context) error {
	if c.tr == nil {
		b, err := c.st.Guard().Bundle(ctx)
		if errors.Is(err, store.ErrNotFound) {
			return ErrNoBundle
		}
		if err != nil {
			return err
		}
		tr, err := pqcrypto.NewTrust(b.Bundle, pqcrypto.HexID(b.Fingerprint))
		if err != nil {
			return fmt.Errorf("cptrust: stored bundle: %w", err)
		}
		c.tr, c.seq, c.hasPending = tr, 0, false
	}
	ms, err := c.st.Guard().Manifests(ctx, c.seq)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if _, err := c.tr.Accept(m.Manifest); err != nil {
			c.tr = nil // never serve a partial replay
			return fmt.Errorf("cptrust: stored manifest %d: %w", m.Seq, err)
		}
		c.seq = m.Seq
		c.hasPending = c.hasPending || m.Pending
	}
	return nil
}

// View runs fn against the current verified state. fn must not keep tr.
func (c *Trust) View(ctx context.Context, fn func(tr *pqcrypto.Trust) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.catchUp(ctx); err != nil {
		return err
	}
	if c.hasPending {
		// Activation can be written by a replica without appending to the verification log.
		digests, err := c.st.Guard().PendingPolicyDigests(ctx, c.seq)
		if err != nil {
			return err
		}
		pending := make(map[pqcrypto.HexID]bool, len(digests))
		for _, d := range digests {
			pending[pqcrypto.HexID(d)] = true
		}
		c.tr.SetPendingPolicies(pending)
		c.hasPending = len(pending) > 0
	}
	return fn(c.tr)
}

// Submit verifies a manifest against the current state and persists it. A manifest the
// state already holds is an idempotent success (added false). Equivocation is audited as an
// alert before the error is returned.
func (c *Trust) Submit(ctx context.Context, raw []byte, actor, ip string) (*pqcrypto.Record, bool, error) {
	return c.submit(ctx, raw, actor, ip, false)
}

// StagePolicy verifies a held account's policy in sequence without activating it.
func (c *Trust) StagePolicy(ctx context.Context, raw []byte, actor string) error {
	_, _, err := c.submit(ctx, raw, actor, "", true)
	return err
}

func (c *Trust) submit(ctx context.Context, raw []byte, actor, ip string, pending bool) (*pqcrypto.Record, bool, error) {
	if len(raw) > MaxManifest {
		return nil, false, ErrTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for attempt := 0; ; attempt++ {
		if err := c.catchUp(ctx); err != nil {
			return nil, false, err
		}
		before := len(c.tr.Records())
		rec, err := c.tr.Accept(raw)
		if errors.Is(err, pqcrypto.ErrEquivocation) {
			typ, _ := pqcrypto.PeekType(raw)
			log.Printf("[TRUST] ALERT: equivocating %s manifest refused", logType(typ))
			if aerr := c.st.Audit().LogAudit(ctx, &store.AuditRecord{UserID: actor, Action: "trust.equivocation", Resource: "manifest:" + typ, Details: "severity=critical", IPAddress: ip}); aerr != nil {
				return nil, false, aerr
			}
		}
		if err != nil {
			return nil, false, err
		}
		if len(c.tr.Records()) == before {
			return rec, false, nil
		}
		tm := &store.TrustManifest{Seq: c.seq + 1, Type: rec.Type, ScopeID: string(rec.ScopeID),
			Epoch: uint64(rec.Epoch), Digest: string(rec.Digest.Hex()), Manifest: rec.Canonical, Pending: pending}
		if p, ok := rec.Manifest.(*pqcrypto.PolicyManifest); ok {
			tm.TargetDescriptor = string(p.TargetDescriptorDigest)
		}
		action := "trust.manifest_accepted"
		if pending {
			action = "trust.policy_staged"
		}
		err = c.st.Guard().AppendManifest(ctx, tm,
			&store.AuditRecord{UserID: actor, Action: action, Resource: rec.Type + ":" + string(rec.ScopeID),
				Details: "epoch=" + rec.Epoch.String() + " digest=" + string(rec.Digest.Hex()), IPAddress: ip})
		if err == nil {
			c.seq++
			c.hasPending = c.hasPending || pending
			return rec, true, nil
		}
		c.tr = nil // the in-memory Accept is not persisted: rebuild from the database
		if !errors.Is(err, store.ErrConflict) || attempt > 0 {
			return nil, false, err
		}
	}
}

// manifestTypes are the manifest types a log line may name.
var manifestTypes = []string{pqcrypto.TypeBootstrap, pqcrypto.TypeCustodianSet, pqcrypto.TypeRecoveryKey,
	pqcrypto.TypePool, pqcrypto.TypePolicy, pqcrypto.TypeKeyEnrollment}

// logType returns typ only when it is a known manifest type, so no submitted text reaches
// the log.
func logType(typ string) string {
	for _, k := range manifestTypes {
		if k == typ {
			return k
		}
	}
	return "unknown"
}
