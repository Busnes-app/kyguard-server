package brokerproto_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyguard-server/internal/brokerproto"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto/pqtest"
	"github.com/Busnes-app/kyguard-server/internal/store"
)

// rotate runs one full rotation over the channel and returns its envelope and receipts.
func (f *vaultFixture) rotate(op pqcrypto.UUID) (*pqcrypto.SecretEnvelope, brokerproto.ChainState) {
	f.t.Helper()
	v, err := f.reserve(op, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	e, raw := f.envelope(v)
	if err := f.call(brokerproto.MsgEnvelope, brokerproto.EnvelopeRequest{OperationID: op, Envelope: raw}, nil); err != nil {
		f.t.Fatal(err)
	}
	if err := f.intent(op, v, e.EnvelopeID); err != nil {
		f.t.Fatal(err)
	}
	c := f.chain(e, raw, op)
	if err := f.call(brokerproto.MsgReceipts, brokerproto.ReceiptsRequest{OperationID: op, AccountID: f.acct(), Receipts: c.Receipts}, nil); err != nil {
		f.t.Fatal(err)
	}
	return e, c
}

// chain is e with commit_target and release by op, as the broker journals it.
func (f *vaultFixture) chain(e *pqcrypto.SecretEnvelope, raw []byte, op pqcrypto.UUID) brokerproto.ChainState {
	r1, h1 := f.receipt(e, 1, pqcrypto.ZeroHex, pqcrypto.ReceiptCommitTarget, "", op)
	r2, _ := f.receipt(e, 2, h1, pqcrypto.ReceiptRelease, "", op)
	return brokerproto.ChainState{Envelope: raw, Receipts: []pqcrypto.B64{r1, r2}}
}

func (f *vaultFixture) hold() {
	f.t.Helper()
	ctx := context.Background()
	if err := f.cp.Store.Settings().SetSetting(ctx, store.RestoreHoldSetting, "1"); err != nil {
		f.t.Fatal(err)
	}
	if n, err := f.cp.Store.Vault().HoldRestoredAccounts(ctx); err != nil || n == 0 {
		f.t.Fatalf("hold: %d, %v", n, err)
	}
}

func (f *vaultFixture) cpAccount() *store.Account {
	f.t.Helper()
	a, err := f.cp.Store.Vault().GetAccount(context.Background(), string(f.acct()))
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

// §13 1A acceptance test 14, Control Plane half: restored from a capsule taken after v2 was
// reserved, the Control Plane holds the account, takes the broker's v2 chain, releases the
// restored lock and allocates v3 next, never v2 again.
func TestReconcileTakesTheBrokersNewerChain(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	e1, _ := f.rotate(pqtest.UUID())
	op2 := pqtest.UUID()
	if v, err := f.reserve(op2, 0); err != nil || v != 2 {
		t.Fatalf("reserve v2: %v %v", v, err)
	}
	// The capsule ends here. After it the broker finished v2; the restored Control Plane
	// holds op2's lock and v1 as current.
	e2, raw2 := f.envelope(2)
	c2 := f.chain(e2, raw2, op2)
	f.hold()

	var st brokerproto.AccountState
	if err := f.call(brokerproto.MsgSyncAccount, brokerproto.SyncAccountRequest{AccountID: f.acct(), AfterVersion: 2}, &st); err != nil {
		t.Fatal(err)
	}
	if !st.Reconcile || st.CurrentVersion != 1 {
		t.Fatalf("sync of a held account: reconcile %v current %s", st.Reconcile, st.CurrentVersion)
	}
	if _, err := f.reserve(pqtest.UUID(), 2); !remote(err, "locked") {
		t.Fatalf("reserve beside the restored lock: %v", err)
	}
	// The first request carries the chain; only Done lifts the hold.
	req := brokerproto.ReconcileRequest{AccountID: f.acct(), Chains: []brokerproto.ChainState{c2}, HighestVersion: 2}
	if err := f.call(brokerproto.MsgReconcile, req, nil); err != nil {
		t.Fatal(err)
	}
	if a := f.cpAccount(); !a.ReconcilePending || a.CurrentEnvelopeID != string(e2.EnvelopeID) || f.lock() != "" {
		t.Fatalf("after the chain: held %v current %s lock %q", a.ReconcilePending, a.CurrentEnvelopeID, f.lock())
	}
	done := brokerproto.ReconcileRequest{AccountID: f.acct(), Chains: []brokerproto.ChainState{}, HighestVersion: 2, Health: "healthy", Done: true}
	for range 2 { // the second time is a retry after a lost acknowledgement
		if err := f.call(brokerproto.MsgReconcile, req, nil); err != nil {
			t.Fatal(err)
		}
		if err := f.call(brokerproto.MsgReconcile, done, nil); err != nil {
			t.Fatal(err)
		}
	}
	a := f.cpAccount()
	if a.ReconcilePending || a.CurrentVersion != 2 || a.HighestSecretVersion != 2 || a.Health != "healthy" {
		t.Fatalf("after reconciliation: %+v", a)
	}
	c, err := f.cp.Store.Vault().Chain(ctx, string(f.acct()), string(e2.EnvelopeID))
	if err != nil || len(c.Receipts) != 2 {
		t.Fatalf("v2 chain: %+v, %v", c, err)
	}
	if c1, err := f.cp.Store.Vault().Chain(ctx, string(f.acct()), string(e1.EnvelopeID)); err != nil || len(c1.Receipts) != 2 {
		t.Fatalf("v1 chain: %+v, %v", c1, err)
	}
	if v, err := f.reserve(pqtest.UUID(), 0); err != nil || v != 3 {
		t.Fatalf("next reservation: %v %v", v, err)
	}
}

// An envelope whose reservation the capsule never saw raises the version counter.
func TestReconcileRaisesTheCounterForALostReservation(t *testing.T) {
	f := newVault(t)
	f.rotate(pqtest.UUID())
	f.hold()
	if _, err := f.reserve(pqtest.UUID(), 5); !remote(err, "reconcile_pending") {
		t.Fatalf("reserve while held: %v", err)
	}
	e5, raw5 := f.envelope(5)
	req := brokerproto.ReconcileRequest{AccountID: f.acct(), Chains: []brokerproto.ChainState{f.chain(e5, raw5, pqtest.UUID())}, HighestVersion: 4, Done: true}
	if err := f.call(brokerproto.MsgReconcile, req, nil); err != nil {
		t.Fatal(err)
	}
	if a := f.cpAccount(); a.ReconcilePending || a.CurrentVersion != 5 || a.HighestSecretVersion != 5 {
		t.Fatalf("after reconciliation: %+v", a)
	}
	if v, err := f.reserve(pqtest.UUID(), 0); err != nil || v != 6 {
		t.Fatalf("next reservation: %v %v", v, err)
	}
}

// Reconciliation takes only what verifies and extends the store: another account's chain,
// a forged receipt and a chain that diverges from the stored one change nothing.
func TestReconcileRefusesWhatDoesNotVerifyOrExtend(t *testing.T) {
	f := newVault(t)
	op1 := pqtest.UUID()
	e1, c1 := f.rotate(op1)
	before := f.cpAccount()

	other := f.cp.Account(nil)
	h := pqcrypto.Header{Type: pqcrypto.TypeEnvelope, DeploymentID: f.cp.Dep.ID, Epoch: 1,
		Scope: pqcrypto.Scope{Kind: pqcrypto.ScopeAccount, ID: other.AccountID}, SignerRole: pqcrypto.RoleBroker}
	d, _ := pqcrypto.ObjDigest(other)
	eo, err := pqcrypto.Seal(h, pqcrypto.KindManaged, pqtest.UUID(), 9, d.Hex(), 0, before.CreatedAt, []byte("x"),
		[]pqcrypto.SealTo{{Type: pqcrypto.RecipientBroker, ID: string(f.b.ID), Pub: f.b.Enc.Public().Bytes()}})
	if err != nil {
		t.Fatal(err)
	}
	foreign := f.chain(eo, f.signed(eo), pqtest.UUID())

	e2, raw2 := f.envelope(2)
	forged := f.chain(e2, raw2, pqtest.UUID())
	var rf pqcrypto.EnvelopeReceipt // the release turned into an abort after signing
	pqtest.Decode(t, forged.Receipts[1], &rf)
	rf.ReceiptType, rf.Reason = pqcrypto.ReceiptAbort, pqcrypto.ReasonRefused
	forged.Receipts[1] = pqtest.Canon(t, &rf)

	// v1 with a valid first receipt other than the one the store holds.
	other1, _ := f.receipt(e1, 1, pqcrypto.ZeroHex, pqcrypto.ReceiptCommitTarget, "", pqtest.UUID())
	diverging := brokerproto.ChainState{Envelope: c1.Envelope, Receipts: []pqcrypto.B64{other1}}

	for _, tc := range []struct {
		name, code string
		c          brokerproto.ChainState
	}{{"foreign", string(pqcrypto.ErrHeader), foreign}, {"forged", string(pqcrypto.ErrSignature), forged}, {"diverging", "conflict", diverging}} {
		req := brokerproto.ReconcileRequest{AccountID: f.acct(), Chains: []brokerproto.ChainState{tc.c}, HighestVersion: 9, Done: true}
		if err := f.call(brokerproto.MsgReconcile, req, nil); !remote(err, tc.code) {
			t.Fatalf("%s chain: %v", tc.name, err)
		}
	}
	if a := f.cpAccount(); a.CurrentEnvelopeID != before.CurrentEnvelopeID || a.HighestSecretVersion != before.HighestSecretVersion {
		t.Fatalf("state changed: %+v", a)
	}
	if _, err := f.cp.Store.Vault().Chain(context.Background(), string(f.acct()), string(e2.EnvelopeID)); err == nil {
		t.Fatal("the forged chain's envelope was stored")
	}
}

// Manifests the Control Plane lost come back from the broker through Submit, with the
// descriptors their policies pin; an older epoch is refused and an unpinned descriptor
// skipped.
func TestManifestUploadRestoresPoliciesAndDescriptors(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	raw1 := f.cp.Dep.Signed(t, f.pol)
	desc2, dg2 := f.cp.Dep.SSHTarget(t, f.acct(), pqtest.UUID(), "db2.example.test", 22, "svc", pqcrypto.HexID(strings.Repeat("cd", 32)))
	p2 := *f.pol
	p2.Signatures, p2.Epoch, p2.TargetDescriptorDigest = nil, 2, dg2
	raw2 := f.cp.Dep.Signed(t, &p2)
	stray, dgStray := f.cp.Dep.SSHTarget(t, f.acct(), pqtest.UUID(), "db3.example.test", 22, "svc", pqcrypto.HexID(strings.Repeat("ef", 32)))

	req := brokerproto.ManifestsRequest{Manifests: []pqcrypto.B64{raw2}, Descriptors: []pqcrypto.B64{desc2, stray}}
	for range 2 { // a retry is idempotent
		if err := f.call(brokerproto.MsgManifests, req, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.cp.L.Trust.View(ctx, func(tr *pqcrypto.Trust) error {
		if p, _ := tr.Policy(f.acct()); p.Epoch != 2 {
			t.Errorf("policy epoch %s", p.Epoch)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cp.Store.Vault().TargetDescriptor(ctx, string(dg2)); err != nil {
		t.Fatalf("pinned descriptor: %v", err)
	}
	if _, err := f.cp.Store.Vault().TargetDescriptor(ctx, string(dgStray)); err == nil {
		t.Fatal("an unpinned descriptor was stored")
	}
	if err := f.call(brokerproto.MsgManifests, brokerproto.ManifestsRequest{Manifests: []pqcrypto.B64{raw1}}, nil); !remote(err, string(pqcrypto.ErrRollback)) {
		t.Fatalf("older epoch: %v", err)
	}
}

func (f *vaultFixture) lock() string {
	op, _, _ := f.cp.Store.Vault().Lock(context.Background(), string(f.acct()))
	return op
}

// failDescriptors is a store whose descriptor writes fail.
type failDescriptors struct{ store.Store }

func (s failDescriptors) Vault() store.VaultStore { return failDescriptorVault{s.Store.Vault()} }

type failDescriptorVault struct{ store.VaultStore }

func (failDescriptorVault) PutTargetDescriptor(context.Context, string, string, []byte) error {
	return errors.New("disk full")
}

// A descriptor that fails to store leaves its policy unaccepted, so the broker's next upload
// sends both again (PR Reviewer Guide "Incomplete Recovery" on #38).
func TestAFailedDescriptorLeavesItsPolicyForTheNextUpload(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	desc2, dg2 := f.cp.Dep.SSHTarget(t, f.acct(), pqtest.UUID(), "db2.example.test", 22, "svc", pqcrypto.HexID(strings.Repeat("cd", 32)))
	p2 := *f.pol
	p2.Signatures, p2.Epoch, p2.TargetDescriptorDigest = nil, 2, dg2
	req := brokerproto.ManifestsRequest{Manifests: []pqcrypto.B64{f.cp.Dep.Signed(t, &p2)}, Descriptors: []pqcrypto.B64{desc2}}
	epoch := func() pqcrypto.Counter {
		var e pqcrypto.Counter
		if err := f.cp.L.Trust.View(ctx, func(tr *pqcrypto.Trust) error {
			p, _ := tr.Policy(f.acct())
			e = p.Epoch
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return e
	}
	real := f.cp.L.Store
	f.cp.L.Store = failDescriptors{real}
	if err := f.call(brokerproto.MsgManifests, req, nil); err == nil {
		t.Fatal("accepted with the descriptor unstored")
	}
	f.cp.L.Store = real
	if e := epoch(); e != 1 {
		t.Fatalf("policy epoch %s accepted without its descriptor", e)
	}
	if err := f.call(brokerproto.MsgManifests, req, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cp.Store.Vault().TargetDescriptor(ctx, string(dg2)); err != nil || epoch() != 2 {
		t.Fatalf("after the retry: epoch %s, descriptor %v", epoch(), err)
	}
}

// A broker restores managed policies only for its own pool's accounts and only with their
// descriptors: another pool's policy, or one whose descriptor it cannot supply, waits for
// the broker that can (security review of #38, "Require the descriptor").
func TestAnotherPoolsPolicyWaitsForItsOwnBroker(t *testing.T) {
	f := newVault(t)
	ctx := context.Background()
	pool2, acct2, asset2 := pqtest.UUID(), pqtest.UUID(), pqtest.UUID()
	if err := f.cp.Store.Guard().CreatePool(ctx, &store.BrokerPool{ID: string(pool2), Name: "pool2", CreatedAt: time.Now().UTC()}, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.cp.Store.Vault().CreateAsset(ctx, &store.Asset{ID: string(asset2), Name: "host2"}); err != nil {
		t.Fatal(err)
	}
	if err := f.cp.Store.Vault().CreateAccount(ctx, &store.Account{ID: string(acct2), AssetID: string(asset2), Name: "svc", AccountKind: pqcrypto.KindManaged, PoolID: string(pool2)}); err != nil {
		t.Fatal(err)
	}
	d1, dg1 := f.cp.Dep.SSHTarget(t, acct2, asset2, "db1.example.test", 22, "svc", pqcrypto.HexID(strings.Repeat("ab", 32)))
	if err := f.cp.Store.Vault().PutTargetDescriptor(ctx, string(dg1), string(acct2), d1); err != nil {
		t.Fatal(err)
	}
	f.cp.Submit(f.cp.Dep.Signed(t, f.cp.Dep.ManagedPolicy(acct2, pool2, 1, dg1)))
	epoch := func(acct pqcrypto.UUID) pqcrypto.Counter {
		var e pqcrypto.Counter
		f.cp.L.Trust.View(ctx, func(tr *pqcrypto.Trust) error {
			p, _ := tr.Policy(acct)
			e = p.Epoch
			return nil
		})
		return e
	}

	other, otherDg := f.cp.Dep.SSHTarget(t, acct2, asset2, "db2.example.test", 22, "svc", pqcrypto.HexID(strings.Repeat("cd", 32)))
	p2 := f.cp.Dep.ManagedPolicy(acct2, pool2, 2, otherDg)
	_, ownDg := f.cp.Dep.SSHTarget(t, f.acct(), pqtest.UUID(), "db3.example.test", 22, "svc", pqcrypto.HexID(strings.Repeat("ef", 32)))
	own := *f.pol
	own.Signatures, own.Epoch, own.TargetDescriptorDigest = nil, 2, ownDg
	req := brokerproto.ManifestsRequest{Manifests: []pqcrypto.B64{f.cp.Dep.Signed(t, p2), f.cp.Dep.Signed(t, &own)}, Descriptors: []pqcrypto.B64{other}}
	if err := f.call(brokerproto.MsgManifests, req, nil); err != nil {
		t.Fatal(err)
	}
	if e2, e1 := epoch(acct2), epoch(f.acct()); e2 != 1 || e1 != 1 {
		t.Fatalf("accepted without the owning broker or the descriptor: other pool epoch %s, own epoch %s", e2, e1)
	}
	if _, err := f.cp.Store.Vault().TargetDescriptor(ctx, string(otherDg)); err == nil {
		t.Fatal("stored another pool's descriptor")
	}
}
