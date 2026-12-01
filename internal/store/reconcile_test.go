package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A restore holds each managed account in a broker pool once, and no vault-only account,
// which no broker reconciles: no new version, enrollment or transaction until its broker has
// reconciled it, and Reconciled raises the counter before lifting the hold.
func TestARestoreHoldsAccountsUntilReconciled(t *testing.T) {
	s, g := guardStoreFor(t)
	v, acct := s.Vault(), "ac"
	ctx := context.Background()
	if err := g.CreatePool(ctx, &BrokerPool{ID: "pool", Name: "pool", CreatedAt: time.Now().UTC()}, nil); err != nil {
		t.Fatal(err)
	}
	if err := v.CreateAsset(ctx, &Asset{ID: "as", Name: "host"}); err != nil {
		t.Fatal(err)
	}
	if err := v.CreateAccount(ctx, &Account{ID: acct, AssetID: "as", Name: "svc", AccountKind: "managed", PoolID: "pool"}); err != nil {
		t.Fatal(err)
	}
	if err := v.CreateAccount(ctx, &Account{ID: "vault-only", AssetID: "as", Name: "shared", AccountKind: "vaulted"}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if a, err := v.GetAccount(ctx, "vault-only"); err != nil || a.ReconcilePending {
			t.Errorf("vault-only account held: %+v, %v", a, err)
		}
	}()
	if n, err := v.HoldRestoredAccounts(ctx); err != nil || n != 0 {
		t.Fatalf("without a restore: %d, %v", n, err)
	}
	if err := s.Settings().SetSetting(ctx, RestoreHoldSetting, "1"); err != nil {
		t.Fatal(err)
	}
	if n, err := v.HoldRestoredAccounts(ctx); err != nil || n != 1 {
		t.Fatalf("hold: %d, %v", n, err)
	}
	if n, err := v.HoldRestoredAccounts(ctx); err != nil || n != 0 {
		t.Fatalf("a second start holds again: %d, %v", n, err)
	}
	if a, err := v.GetAccount(ctx, acct); err != nil || !a.ReconcilePending {
		t.Fatalf("not held: %+v, %v", a, err)
	}
	if _, err := v.Reserve(ctx, acct, "op", 0); !errors.Is(err, ErrReconcilePending) {
		t.Fatalf("reserve: %v", err)
	}
	if _, err := v.ReserveEnrollment(ctx, acct, "enr", "req", time.Now(), time.Minute); !errors.Is(err, ErrReconcilePending) {
		t.Fatalf("enrollment: %v", err)
	}
	if err := v.PutTx(ctx, "req", acct, "vault_checkout", "dt", []byte("{}")); !errors.Is(err, ErrReconcilePending) {
		t.Fatalf("transaction: %v", err)
	}

	if err := v.Reconciled(ctx, acct, 7, "quarantined", "write_outcome_unknown", ""); err != nil {
		t.Fatal(err)
	}
	a, err := v.GetAccount(ctx, acct)
	if err != nil || a.ReconcilePending || a.HighestSecretVersion != 7 || a.Health != "quarantined" {
		t.Fatalf("after reconciliation: %+v, %v", a, err)
	}
	if ver, err := v.Reserve(ctx, acct, "op", 0); err != nil || ver != 8 {
		t.Fatalf("reserve after reconciliation: %d, %v", ver, err)
	}
	// A lower report never lowers the counter.
	if err := v.Reconciled(ctx, acct, 2, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if a, _ := v.GetAccount(ctx, acct); a.HighestSecretVersion != 8 || a.Health != "quarantined" {
		t.Fatalf("lowered: %+v", a)
	}
}

// Reconciled keeps the lease the broker lists as open and closes one it does not as
// closed_by_reconcile, audited once in the same transaction (§3.7).
func TestReconciledClosesALeaseTheBrokerDoesNotList(t *testing.T) {
	s, g := guardStoreFor(t)
	v, acct := s.Vault(), "ac"
	ctx := context.Background()
	if err := v.CreateAsset(ctx, &Asset{ID: "as", Name: "host"}); err != nil {
		t.Fatal(err)
	}
	if err := v.CreateAccount(ctx, &Account{ID: acct, AssetID: "as", Name: "svc", AccountKind: "managed"}); err != nil {
		t.Fatal(err)
	}
	if err := g.AppendManifest(ctx, &TrustManifest{Seq: 1, Type: "policy", ScopeID: acct, Epoch: 1, Digest: "p1", Manifest: []byte(`{"p":1}`), TargetDescriptor: "d1"}, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := v.MirrorLease(ctx, &Lease{RequestID: "lease", AccountID: acct, BrokerID: "b", SecretVersion: 1, State: "rotation_pending",
		PolicyDigest: "p1", TargetDescriptorDigest: "d1", OpenedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	audited := func() int {
		t.Helper()
		recs, _, err := s.Audit().ListAuditRecords(ctx, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range recs {
			if r.Action == "lease.closed_by_reconcile" && r.Resource == "lease:lease" {
				n++
			}
		}
		return n
	}
	if err := v.Reconciled(ctx, acct, 1, "", "", "lease"); err != nil {
		t.Fatal(err)
	}
	if l, err := v.GetLease(ctx, "lease"); err != nil || l.State != "rotation_pending" || audited() != 0 {
		t.Fatalf("listed lease: %+v, %v", l, err)
	}
	for range 2 {
		if err := v.Reconciled(ctx, acct, 1, "", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := v.GetLease(ctx, "lease"); err != nil || l.State != "closed" || l.CloseReason != "closed_by_reconcile" || audited() != 1 {
		t.Fatalf("unlisted lease: %+v, %v, audited %d", l, err, audited())
	}
	if err := s.Audit().VerifyAuditChain(ctx); err != nil {
		t.Fatal(err)
	}
}

// PutHistory stores an envelope no lock reserved, raises the counter, and refuses another
// envelope under the same ID or version.
func TestHistoryEnvelopesRaiseTheCounter(t *testing.T) {
	v, acct := vaultAccount(t)
	ctx := context.Background()
	e := &StoredEnvelope{EnvelopeID: "e5", AccountID: acct, SecretVersion: 5, EnvelopeKind: "managed", Digest: "d5", Envelope: []byte(`{"v":5}`)}
	if err := v.PutHistory(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := v.PutHistory(ctx, e); err != nil {
		t.Fatalf("identical retry: %v", err)
	}
	for _, bad := range []*StoredEnvelope{
		{EnvelopeID: "e5", AccountID: acct, SecretVersion: 5, EnvelopeKind: "managed", Digest: "dx", Envelope: []byte(`{"v":"x"}`)},
		{EnvelopeID: "e6", AccountID: acct, SecretVersion: 5, EnvelopeKind: "managed", Digest: "d6", Envelope: []byte(`{"v":6}`)},
	} {
		if err := v.PutHistory(ctx, bad); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: %v", bad.EnvelopeID, err)
		}
	}
	if err := v.PutHistory(ctx, &StoredEnvelope{EnvelopeID: "eo", AccountID: "other", SecretVersion: 1, EnvelopeKind: "managed", Digest: "do", Envelope: []byte("{}")}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown account: %v", err)
	}
	if ver, err := v.Reserve(ctx, acct, "op", 0); err != nil || ver != 6 {
		t.Fatalf("reserve after history: %d, %v", ver, err)
	}
	if c, err := v.Chain(ctx, acct, "e5"); err != nil || c.Envelope.SecretVersion != 5 {
		t.Fatalf("chain: %+v, %v", c, err)
	}
}

// An abort releases the rotation lock that reserved its envelope's version, as a restore can
// leave one a later enrollment superseded, and no lock at another version (security review
// of #38).
func TestAnAbortReleasesOnlyItsEnvelopesRotationLock(t *testing.T) {
	v, acct := vaultAccount(t)
	ctx := context.Background()
	ver, err := v.Reserve(ctx, acct, "stuck", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.PutEnvelope(ctx, "stuck", &StoredEnvelope{EnvelopeID: "e1", AccountID: acct, SecretVersion: ver, EnvelopeKind: "managed", Digest: "d1", Envelope: []byte(`{"v":1}`)}); err != nil {
		t.Fatal(err)
	}
	abort := func(seq uint64, prev, digest string) {
		t.Helper()
		r := &StoredReceipt{EnvelopeID: "e1", ReceiptSeq: seq, ReceiptType: "abort", OperationID: "enr", Digest: digest, PrevReceiptHash: prev, Receipt: []byte(digest)}
		if err := v.Complete(ctx, "enr", acct, []*StoredReceipt{r}, "", "", LockKeep); err != nil {
			t.Fatal(err)
		}
	}
	abort(1, zeroHash, "h1") // the enrollment's superseding abort, from reconciliation
	if op, _, _ := v.Lock(ctx, acct); op != "" {
		t.Fatalf("superseded lock %q kept", op)
	}
	if _, err := v.Reserve(ctx, acct, "next", 0); err != nil {
		t.Fatal(err)
	}
	abort(2, "h1", "h2")
	if op, _, _ := v.Lock(ctx, acct); op != "next" {
		t.Fatalf("lock at another version: %q", op)
	}
}
