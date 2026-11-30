// Package brokertest runs a Control Plane broker listener in-process for tests: a store with
// an imported bundle, a broker CA, one pool and the listener on a local TLS port. Import it
// from _test.go files only.
package brokertest

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/recoverykey"

	"github.com/Busnes-app/kyguard-server/internal/brokerproto"
	"github.com/Busnes-app/kyguard-server/internal/config"
	"github.com/Busnes-app/kyguard-server/internal/cptrust"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto"
	"github.com/Busnes-app/kyguard-server/internal/pqcrypto/pqtest"
	"github.com/Busnes-app/kyguard-server/internal/store"
	"github.com/Busnes-app/kyguard-server/internal/testdb"
)

// Host is the hostname the listener certificate names; the listener binds it.
const Host = "127.0.0.1"

// CP is the Control Plane side.
type CP struct {
	T     *testing.T
	Store store.Store
	Dep   *pqtest.Deployment
	CA    *brokerproto.CA
	L     *brokerproto.Listener
	Srv   *httptest.Server
	Pool  pqcrypto.UUID
	db    config.DatabaseConfig
}

// NewCP starts a listener for Host.
func NewCP(t *testing.T) *CP {
	t.Helper()
	ctx := context.Background()
	db := testdb.Config(t)
	st, err := store.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ca, err := brokerproto.CreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := &CP{T: t, Store: st, Dep: pqtest.New(t), CA: ca, Pool: pqtest.UUID(), db: db}
	if err := st.Guard().ImportBundle(ctx, &store.BootstrapBundle{DeploymentID: string(c.Dep.ID), Fingerprint: string(c.Dep.Fingerprint), Bundle: c.Dep.Bundle}, "host"); err != nil {
		t.Fatal(err)
	}
	if err := st.Guard().CreatePool(ctx, &store.BrokerPool{ID: string(c.Pool), Name: "pool", CreatedAt: time.Now().UTC()}, nil); err != nil {
		t.Fatal(err)
	}
	c.L = &brokerproto.Listener{Store: st, Trust: cptrust.New(st), CA: ca, MinVersion: "0.1.0"}
	c.Srv = c.Serve(Host)
	return c
}

// Serve starts another listener whose certificate names hostname.
func (c *CP) Serve(hostname string) *httptest.Server {
	c.T.Helper()
	leaf, err := c.CA.ListenerCert(hostname)
	if err != nil {
		c.T.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(c.L.Handler())
	srv.TLS = brokerproto.ServerTLS(c.CA, leaf)
	srv.StartTLS()
	c.T.Cleanup(srv.Close)
	return srv
}

// Token mints a pairing token for srv valid for ttl and returns its string form.
func (c *CP) Token(srv *httptest.Server, ttl time.Duration) string {
	c.T.Helper()
	secret := make([]byte, 32)
	rand.Read(secret)
	now := time.Now().UTC()
	if err := c.Store.Guard().CreatePairingToken(context.Background(), &store.PairingToken{TokenHash: brokerproto.HashSecret(secret), PoolID: string(c.Pool), CreatedBy: "admin", CreatedAt: now, ExpiresAt: now.Add(ttl)}, nil); err != nil {
		c.T.Fatal(err)
	}
	s, err := brokerproto.Token{CASHA256: c.CA.SHA256(), Secret: secret, URL: srv.URL}.Encode()
	if err != nil {
		c.T.Fatal(err)
	}
	return s
}

// AdmitPool submits a Custodian-signed manifest for the pool.
func (c *CP) AdmitPool(epoch pqcrypto.Counter, members ...pqcrypto.BrokerMember) []byte {
	c.T.Helper()
	raw := c.Dep.Pool(c.T, c.Pool, epoch, members, nil)
	if _, _, err := c.L.Trust.Submit(context.Background(), raw, "custodian", ""); err != nil {
		c.T.Fatal(err)
	}
	return raw
}

// Broker is a paired test broker driven directly over the channel.
type Broker struct {
	ID     pqcrypto.UUID
	TLS    crypto.Signer
	Sig    *pqcrypto.SigningKey
	Enc    recoverykey.PrivateKey
	Paired *brokerproto.Paired
	Conn   *brokerproto.Conn
}

// PairBroker pairs a new broker against the listener; it is not admitted until AdmitPool
// lists it.
func (c *CP) PairBroker() *Broker {
	c.T.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		c.T.Fatal(err)
	}
	sig, err := pqcrypto.GenerateSigningKey()
	if err != nil {
		c.T.Fatal(err)
	}
	enc, err := recoverykey.Generate()
	if err != nil {
		c.T.Fatal(err)
	}
	tok, err := brokerproto.ParseToken(c.Token(c.Srv, time.Minute))
	if err != nil {
		c.T.Fatal(err)
	}
	p, err := brokerproto.Pair(context.Background(), tok, c.Dep.Fingerprint, k, sig.Public(), enc.Public().Bytes())
	if err != nil {
		c.T.Fatal(err)
	}
	return &Broker{ID: p.BrokerID, TLS: k, Sig: sig, Enc: enc, Paired: p}
}

// Member lists b in a pool manifest.
func (b *Broker) Member(status string) pqcrypto.BrokerMember {
	return (&pqtest.Broker{ID: b.ID, Sig: b.Sig, Enc: b.Enc, CertSHA256: brokerproto.CertSHA256(b.Paired.Cert.Raw)}).Member(status)
}

// Dial opens the channel; it fails unless the broker is admitted.
func (c *CP) Dial(b *Broker) error {
	ctx, cancel := context.WithCancel(context.Background())
	ws, err := brokerproto.Dial(ctx, c.Srv.URL, b.Paired.CACert, tls.Certificate{Certificate: [][]byte{b.Paired.Cert.Raw}, PrivateKey: b.TLS})
	if err != nil {
		cancel()
		return err
	}
	b.Conn = brokerproto.NewConn(ctx, ws)
	c.T.Cleanup(cancel)
	return nil
}

// Account creates a managed account in the pool with an SSH descriptor and a signed policy
// at epoch 1, and returns the policy (mutated by edit before signing, if given).
func (c *CP) Account(edit func(*pqcrypto.PolicyManifest)) *pqcrypto.PolicyManifest {
	c.T.Helper()
	return c.AccountWith(func(acct, asset pqcrypto.UUID) ([]byte, pqcrypto.HexID) {
		return c.Dep.SSHTarget(c.T, acct, asset, "db1.example.test", 22, "svc", pqcrypto.HexID(strings.Repeat("ab", 32)))
	}, edit)
}

// AccountWith is Account with the descriptor target builds.
func (c *CP) AccountWith(target func(acct, asset pqcrypto.UUID) ([]byte, pqcrypto.HexID), edit func(*pqcrypto.PolicyManifest)) *pqcrypto.PolicyManifest {
	c.T.Helper()
	ctx := context.Background()
	acct, asset := pqtest.UUID(), pqtest.UUID()
	v := c.Store.Vault()
	if err := v.CreateAsset(ctx, &store.Asset{ID: string(asset), Name: "host"}); err != nil {
		c.T.Fatal(err)
	}
	if err := v.CreateAccount(ctx, &store.Account{ID: string(acct), AssetID: string(asset), Name: "svc", AccountKind: pqcrypto.KindManaged, PoolID: string(c.Pool)}); err != nil {
		c.T.Fatal(err)
	}
	raw, dg := target(acct, asset)
	if err := v.PutTargetDescriptor(ctx, string(dg), string(acct), raw); err != nil {
		c.T.Fatal(err)
	}
	p := c.Dep.ManagedPolicy(acct, c.Pool, 1, dg)
	if edit != nil {
		edit(p)
	}
	c.Submit(c.Dep.Signed(c.T, p))
	return p
}

// Submit admits a signed manifest on the Control Plane.
func (c *CP) Submit(raw []byte) {
	c.T.Helper()
	if _, _, err := c.L.Trust.Submit(context.Background(), raw, "custodian", ""); err != nil {
		c.T.Fatal(err)
	}
}

// Snapshot copies the Control Plane database to a SQLite file, as a capsule holds it.
func (c *CP) Snapshot() string {
	c.T.Helper()
	ctx := context.Background()
	dest := filepath.Join(c.T.TempDir(), "ky_server.db")
	if c.Store.Driver() == "postgres" {
		if err := c.Store.SnapshotToSQLite(ctx, dest); err != nil {
			c.T.Fatal(err)
		}
		return dest
	}
	db, err := sql.Open("sqlite", c.db.DSN)
	if err != nil {
		c.T.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		c.T.Fatal(err)
	}
	return dest
}

// Restore restarts the Control Plane on a snapshot as a restore leaves it: the same CA and
// bundle and the database as of the snapshot. With held, as `kyguard-server restore` leaves
// it, every managed account is held until its broker reconciles it (spec §9.4 rule 3);
// without, as a database restored by hand. Brokers must Dial again.
func (c *CP) Restore(snapshot string, held bool) {
	c.T.Helper()
	ctx := context.Background()
	db := config.DatabaseConfig{Driver: "sqlite", DSN: snapshot, AuditKey: testdb.AuditKey}
	if c.db.Driver == "postgres" {
		db = testdb.Config(c.T)
		if _, err := store.MigrateToPostgres(ctx, snapshot, db, false); err != nil {
			c.T.Fatal(err)
		}
	}
	st, err := store.Open(ctx, db)
	if err != nil {
		c.T.Fatal(err)
	}
	c.T.Cleanup(func() { st.Close() })
	if held {
		if err := st.Settings().SetSetting(ctx, store.RestoreHoldSetting, "1"); err != nil {
			c.T.Fatal(err)
		}
		if _, err := st.Vault().HoldRestoredAccounts(ctx); err != nil {
			c.T.Fatal(err)
		}
	}
	c.L.CloseAll()
	c.Srv.Close()
	c.Store, c.db = st, db
	c.L = &brokerproto.Listener{Store: st, Trust: cptrust.New(st), CA: c.CA, MinVersion: "0.1.0"}
	c.Srv = c.Serve(Host)
}
