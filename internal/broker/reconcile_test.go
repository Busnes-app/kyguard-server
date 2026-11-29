package broker_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Busnes-app/kyguard-server/internal/broker"
	"github.com/Busnes-app/kyguard-server/internal/broker/brokerrig"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto"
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
	r := newRig(t)
	ctx := context.Background()
	m := r.machine()
	defer m.J.Close()
	var snapshot string
	m.CP = &brokerrig.WrapCP{ControlPlane: r.CPW, OnIntent: func(ctx context.Context, raw []byte) error {
		snapshot = r.cp.Snapshot() // the capsule: v2 reserved and stored, no intent yet
		return r.CPW.Intent(ctx, raw)
	}}
	if err := m.Rotate(ctx, r.pol.AccountID, 0, due); err != nil {
		t.Fatal(err)
	}
	m.CP = r.CPW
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
