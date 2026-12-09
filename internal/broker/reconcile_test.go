package broker_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kyguard-server/internal/broker"
	"github.com/Busnes-app/kyguard-server/internal/broker/brokerrig"
	"github.com/Busnes-app/kyguard-server/internal/cptrust"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto/pqtest"
	"github.com/Busnes-app/kyguard-server/internal/store"
)

// reconnect dials the restored Control Plane and points m at it.
func (r *rig) reconnect(m *broker.Machine) {
	r.T.Helper()
	if err := r.cp.Dial(r.B); err != nil {
		r.T.Fatal(err)
	}
	r.CPW = broker.NewChannelCP(r.B.Conn)
	m.CP = r.CPW
}

// §13 1A acceptance test 14, restore then rotate: the Control Plane comes back from a capsule
// taken during a rotation, after v2 was reserved and stored and before the policy moved to
// epoch 2. The broker uploads the newer policy and v2's chain; the Control Plane releases the
// restored lock, makes v2 current and lifts the hold; the next rotation takes v3.
func TestRestoreThenRotate(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	m := r.machine()
	defer m.J.Close()
	var snapshot string
	// The capsule: v2 reserved and stored, no intent yet. Taken in the hook, not in Intent,
	// so a slow copy cannot use up the acknowledgement timeout.
	m.Hook = func(p string) error {
		if p == "intent" {
			snapshot = r.cp.Snapshot()
		}
		return nil
	}
	if err := m.Rotate(ctx, r.pol.AccountID, 0, due); err != nil {
		t.Fatal(err)
	}
	m.Hook = nil
	v2 := r.account(m).Run
	if v2.SecretVersion != 2 || v2.State != broker.StateReleaseAuthorized {
		t.Fatalf("rotation: %+v", v2)
	}
	p2 := *r.pol
	p2.Signatures, p2.Epoch, p2.MaxCheckoutTTLSeconds = nil, 2, 600
	r.cp.Submit(r.cp.Dep.Signed(t, &p2))
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	r.cp.Restore(snapshot, true)
	if a := r.cpAccount(); !a.ReconcilePending || a.CurrentVersion != 1 || r.cpLock() != string(v2.OperationID) {
		t.Fatalf("restored: held %v current %d lock %q", a.ReconcilePending, a.CurrentVersion, r.cpLock())
	}
	r.reconnect(m)
	r.Alerts = nil
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	a := r.cpAccount()
	if a.ReconcilePending || a.CurrentEnvelopeID != envelopeID(t, v2.NewEnvelope) || a.HighestSecretVersion != 2 || r.cpLock() != "" {
		t.Fatalf("reconciled: %+v, lock %q", a, r.cpLock())
	}
	if err := r.cp.L.Trust.View(ctx, func(tr *pqcrypto.Trust) error {
		if p, _ := tr.Policy(r.pol.AccountID); p.Epoch != 2 || p.MaxCheckoutTTLSeconds != 600 {
			t.Errorf("restored policy: epoch %s", p.Epoch)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(r.Alerts) == 0 {
		t.Fatal("a Control Plane behind the broker raised no alert")
	}

	// A second sync finds nothing behind and uploads nothing.
	r.Alerts = nil
	if err := m.Sync(ctx); err != nil || len(r.Alerts) != 0 {
		t.Fatalf("second sync: %v, alerts %q", err, r.Alerts)
	}
	if err := m.Rotate(ctx, r.pol.AccountID, 0, due); err != nil {
		t.Fatal(err)
	}
	if v3 := r.account(m).Run; v3.SecretVersion != 3 || v3.State != broker.StateReleaseAuthorized {
		t.Fatalf("next rotation: %+v", v3)
	}
	if a := r.cpAccount(); a.CurrentVersion != 3 {
		t.Fatalf("current after the next rotation: v%d", a.CurrentVersion)
	}
}

// A rotation whose receipts the Control Plane never acknowledged is uploaded from the
// pending run: restored from a capsule taken before that rotation reserved v2, the Control
// Plane takes v2, and the broker's retry then finds it stored (security review of #38,
// "unacknowledged run receipts").
func TestRestoreTakesAnUnacknowledgedRotation(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	m := r.machine()
	defer m.J.Close()
	snapshot := r.cp.Snapshot()
	m.CP = &brokerrig.WrapCP{ControlPlane: r.CPW, ReceiptsErr: errors.New("acknowledgement lost")}
	_ = m.Rotate(ctx, r.pol.AccountID, 0, due)
	run := r.account(m).Run
	if run.SecretVersion != 2 || run.Sent || len(run.Receipts) == 0 {
		t.Fatalf("pending run: %+v", run)
	}
	r.cp.Restore(snapshot, true)
	r.reconnect(m)
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if a := r.cpAccount(); a.ReconcilePending || a.CurrentEnvelopeID != envelopeID(t, run.NewEnvelope) || a.HighestSecretVersion != 2 {
		t.Fatalf("reconciled: %+v", a)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if !r.account(m).Run.Sent {
		t.Fatal("the retry was not acknowledged")
	}
	if err := m.Rotate(ctx, r.pol.AccountID, 0, due); err != nil {
		t.Fatal(err)
	}
	if v := r.account(m).Run.SecretVersion; v != 3 {
		t.Fatalf("next rotation took v%s", v)
	}
}

// A database restored by hand is not held, yet the broker still reconciles a chain the
// Control Plane lacks: here the restored copy had reserved v2 and its lock but never stored
// v2 (PR Reviewer Guide "Missed Reconciliation" on #38).
func TestAnUnheldRestoreStillReconciles(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := context.Background()
	m := r.machine()
	defer m.J.Close()
	var snapshot string
	m.CP = &brokerrig.WrapCP{ControlPlane: r.CPW, OnReserve: func(ctx context.Context, account, op pqcrypto.UUID, reported pqcrypto.Counter) (pqcrypto.Counter, error) {
		v, err := r.CPW.Reserve(ctx, account, op, reported)
		snapshot = r.cp.Snapshot()
		return v, err
	}}
	if err := m.Rotate(ctx, r.pol.AccountID, 0, due); err != nil {
		t.Fatal(err)
	}
	m.CP = r.CPW
	v2 := r.account(m).Run
	r.cp.Restore(snapshot, false)
	if a := r.cpAccount(); a.ReconcilePending || a.HighestSecretVersion != 2 || r.cpLock() != string(v2.OperationID) {
		t.Fatalf("restored: %+v, lock %q", a, r.cpLock())
	}
	r.reconnect(m)
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if a := r.cpAccount(); a.CurrentEnvelopeID != envelopeID(t, v2.NewEnvelope) || r.cpLock() != "" {
		t.Fatalf("reconciled: %+v, lock %q", a, r.cpLock())
	}
}

func TestRestoreTwoPoolsAcrossCustodianReplacement(t *testing.T) {
	t.Parallel()
	for _, order := range []struct {
		name  string
		first int
	}{{"pool1-first", 0}, {"pool2-first", 1}} {
		t.Run(order.name, func(t *testing.T) {
			ctx := context.Background()
			first := newRig(t)
			cp := first.cp
			cp.Pool = pqtest.UUID()
			if err := cp.Store.Guard().CreatePool(ctx, &store.BrokerPool{ID: string(cp.Pool), Name: "pool2", CreatedAt: time.Now()}, nil); err != nil {
				t.Fatal(err)
			}
			second := brokerrig.NewWithCP(t, cp, brokerrig.Options{Connector: newTarget(initialPassword), Password: initialPassword})
			rigs := []*brokerrig.Rig{first.Rig, second}
			snap := cp.Snapshot()
			wantEnvelope := map[pqcrypto.UUID]string{}

			for _, r := range rigs {
				a := r.CPAccount()
				raw, digest := cp.Dep.SSHTarget(t, r.Pol.AccountID, pqcrypto.UUID(a.AssetID), "db2.example.test", 22, "svc", pqcrypto.HexID(strings.Repeat("cd", 32)))
				if err := cp.Store.Vault().PutTargetDescriptor(ctx, string(digest), a.ID, raw); err != nil {
					t.Fatal(err)
				}
				p := *r.Pol
				p.Signatures, p.Epoch, p.TargetDescriptorDigest = nil, 2, digest
				cp.Submit(cp.Dep.Signed(t, &p))
				r.Pol = &p
				r.Seed()
				wantEnvelope[p.AccountID] = r.CPAccount().CurrentEnvelopeID
			}
			key, err := pqcrypto.GenerateSigningKey()
			if err != nil {
				t.Fatal(err)
			}
			cs := &pqcrypto.CustodianSetManifest{
				Header:    cp.Dep.Header(pqcrypto.TypeCustodianSet, pqcrypto.ScopeDeployment, cp.Dep.ID, 2),
				Threshold: 1, Custodians: []pqcrypto.Custodian{{CustodianID: pqtest.UUID(), SigPub: key.Public()}},
			}
			cp.Submit(cp.Dep.Signed(t, cs))

			var machines []*broker.Machine
			for _, r := range rigs {
				m := r.Machine()
				defer m.J.Close()
				if err := m.Sync(ctx); err != nil {
					t.Fatal(err)
				}
				machines = append(machines, m)
			}
			cp.Restore(snap, true)
			replica := cptrust.New(cp.Store)
			assertPolicy := func(r *brokerrig.Rig, epoch pqcrypto.Counter) {
				t.Helper()
				if err := replica.View(ctx, func(tr *pqcrypto.Trust) error {
					p, _ := tr.Policy(r.Pol.AccountID)
					if p == nil || p.Epoch != epoch || tr.CustodianSet().Epoch != 2 {
						t.Errorf("expected active policy epoch %s with Custodian epoch 2", epoch)
					}
					d, err := pqcrypto.ObjDigest(r.Pol)
					if err != nil || tr.PolicyByDigest(d.Hex()) == nil {
						t.Errorf("replica lacks verified policy history: %v", err)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			for _, i := range []int{order.first, 1 - order.first} {
				r, m := rigs[i], machines[i]
				if err := cp.Dial(r.B); err != nil {
					t.Fatal(err)
				}
				m.CP = broker.NewChannelCP(r.B.Conn)
				if err := m.Sync(ctx); err != nil {
					t.Fatalf("pool %d sync: %v", i+1, err)
				}
				a := r.CPAccount()
				if a.ReconcilePending || a.CurrentVersion != 2 || a.HighestSecretVersion != 2 || a.CurrentEnvelopeID != wantEnvelope[r.Pol.AccountID] {
					t.Fatalf("pool %d: restored account %+v", i+1, a)
				}
				if chain, err := cp.Store.Vault().Chain(ctx, a.ID, a.CurrentEnvelopeID); err != nil || len(chain.Receipts) != 2 {
					t.Fatalf("pool %d: restore did not recover both receipts: %v", i+1, err)
				}
				if _, err := cp.Store.Vault().TargetDescriptor(ctx, string(r.Pol.TargetDescriptorDigest)); err != nil {
					t.Fatal(err)
				}
				assertPolicy(r, 2)
				if i == order.first {
					waiting := rigs[1-i]
					assertPolicy(waiting, 1)
					if _, err := cp.Store.Vault().TargetDescriptor(ctx, string(waiting.Pol.TargetDescriptorDigest)); !errors.Is(err, store.ErrNotFound) {
						t.Fatalf("peer descriptor before its broker reconnected: %v", err)
					}
					if a := waiting.CPAccount(); !a.ReconcilePending || a.CurrentVersion != 1 {
						t.Fatalf("peer account released early: %+v", a)
					}
					if err := cp.Store.Vault().Reconciled(ctx, string(waiting.Pol.AccountID), 1, "", "", ""); !errors.Is(err, store.ErrReconcilePending) {
						t.Fatalf("finishing before the staged policy was active: %v", err)
					}
				}
			}
		})
	}
}

// The capsule holds a quarantined account's stuck rotation lock; the account was re-enrolled
// after it. Reconciliation's superseding abort releases that restored lock, so the hold lifts
// onto an account that can rotate again (security review of #38, "superseded rotation locks").
func TestRestoreReleasesASupersededRotationLock(t *testing.T) {
	t.Parallel()
	r := newEnrollRig(t, true)
	ctx := context.Background()
	m := r.machine()
	defer m.J.Close()
	quarantineV2(t, r, m)
	stuck := r.account(m).Run
	if r.cpLock() != string(stuck.OperationID) {
		t.Fatalf("lock %q before the capsule", r.cpLock())
	}
	snapshot := r.cp.Snapshot()
	r.target.password = "Reset-By-Operator-1!"
	if _, err := r.enroll(m, "Reset-By-Operator-1!"); err != nil {
		t.Fatal(err)
	}
	r.cp.Restore(snapshot, true)
	r.reconnect(m)
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if a := r.cpAccount(); a.ReconcilePending || a.CurrentVersion != 3 || r.cpLock() != "" {
		t.Fatalf("reconciled: held %v current v%d lock %q", a.ReconcilePending, a.CurrentVersion, r.cpLock())
	}
	if err := m.Rotate(ctx, r.pol.AccountID, 1, due.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if a := r.account(m); a.Run.State != broker.StateReleaseAuthorized || a.Run.SecretVersion != 4 {
		t.Fatalf("next rotation %+v", a.Run)
	}
}

// §13 1A acceptance test 14, last case: the capsule holds a lease in rotation_pending and its
// cleanup's intent; the cleanup released after the snapshot. Reconciliation completes the
// intent from the broker's receipts and closes the lease the broker no longer lists as
// closed_by_reconcile, audited, so the next checkout's lease is mirrored.
func TestRestoreClosesALeaseWhoseCleanupReleased(t *testing.T) {
	t.Parallel()
	c := newCheckoutRig(t)
	ctx := context.Background()
	co := c.open(3600)
	if err := c.m.Checkin(ctx, co.RequestID); err != nil {
		t.Fatal(err)
	}
	pop, _ := co.Proof(c.challenge(co.RequestID), pqcrypto.PurposeCheckin)
	if err := c.m.Proof(ctx, co.RequestID, pop); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	c.m.CP = &brokerrig.WrapCP{ControlPlane: c.CPW, OnIntent: func(ctx context.Context, raw []byte) error {
		err := c.CPW.Intent(ctx, raw)
		snapshot = c.cp.Snapshot()
		return err
	}}
	if err := c.m.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	c.m.CP = c.CPW
	cleanup := c.account(c.m).Run
	if l := c.account(c.m).Lease; snapshot == "" || l.State != broker.LeaseClosed || cleanup.State != broker.StateReleaseAuthorized {
		t.Fatalf("cleanup %+v, lease %+v", cleanup, l)
	}
	acct := string(c.pol.AccountID)

	c.cp.Restore(snapshot, true)
	v := c.cp.Store.Vault()
	if l, err := v.GetLease(ctx, string(co.RequestID)); err != nil || l.State != broker.LeaseRotationPending {
		t.Fatalf("restored lease %+v, %v", l, err)
	}
	if run, err := v.GetRun(ctx, acct, string(cleanup.OperationID)); err != nil || run.State != broker.StateMutating {
		t.Fatalf("restored intent %+v, %v", run, err)
	}
	c.reconnect(c.m)
	if err := c.m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if l, err := v.GetLease(ctx, string(co.RequestID)); err != nil || l.State != broker.LeaseClosed || l.CloseReason != "closed_by_reconcile" {
		t.Fatalf("reconciled lease %+v, %v", l, err)
	}
	if run, err := v.GetRun(ctx, acct, string(cleanup.OperationID)); err != nil || run.State != broker.StateReleaseAuthorized {
		t.Fatalf("reconciled intent %+v, %v", run, err)
	}
	if a := c.cpAccount(); a.ReconcilePending || a.CurrentVersion != 2 || c.cpLock() != "" {
		t.Fatalf("reconciled: %+v, lock %q", a, c.cpLock())
	}
	recs, _, err := c.cp.Store.Audit().ListAuditRecords(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	audited := 0
	for _, r := range recs {
		if r.Action == "lease.closed_by_reconcile" && r.Resource == "lease:"+string(co.RequestID) {
			audited++
		}
	}
	if audited != 1 {
		t.Fatalf("closed_by_reconcile audited %d times", audited)
	}

	next := c.open(3600)
	if l, err := v.GetLease(ctx, string(next.RequestID)); err != nil || l.State != broker.LeaseActive {
		t.Fatalf("next lease %+v, %v", l, err)
	}
}

// A lease the broker still holds open survives reconciliation, and its cleanup later closes
// it as usual.
func TestRestoreKeepsALeaseTheBrokerHoldsOpen(t *testing.T) {
	t.Parallel()
	c := newCheckoutRig(t)
	ctx := context.Background()
	co := c.open(3600)
	c.cp.Restore(c.cp.Snapshot(), true)
	c.reconnect(c.m)
	if err := c.m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	v := c.cp.Store.Vault()
	if l, err := v.GetLease(ctx, string(co.RequestID)); err != nil || l.State != broker.LeaseActive || c.cpAccount().ReconcilePending {
		t.Fatalf("reconciled lease %+v, %v", l, err)
	}
	if err := c.m.Checkin(ctx, co.RequestID); err != nil {
		t.Fatal(err)
	}
	pop, _ := co.Proof(c.challenge(co.RequestID), pqcrypto.PurposeCheckin)
	if err := c.m.Proof(ctx, co.RequestID, pop); err != nil {
		t.Fatal(err)
	}
	if err := c.m.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if l, err := v.GetLease(ctx, string(co.RequestID)); err != nil || l.CloseReason != "closed_by_release" {
		t.Fatalf("cleaned up lease %+v, %v", l, err)
	}
}

func envelopeID(t *testing.T, raw []byte) string {
	t.Helper()
	var e struct {
		ID string `json:"envelope_id"`
	}
	if err := json.Unmarshal(raw, &e); err != nil || e.ID == "" {
		t.Fatalf("envelope id: %v", err)
	}
	return e.ID
}
