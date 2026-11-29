package broker_test

import (
	"context"
	"encoding/json"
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

	r.cp.Restore(snapshot)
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
