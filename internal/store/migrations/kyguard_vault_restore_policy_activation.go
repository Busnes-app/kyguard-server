package migrations

func init() {
	registry = append(registry, dialects(304, "kyguard_policy_activation", `
ALTER TABLE trust_manifests ADD COLUMN pending INTEGER NOT NULL DEFAULT 0 CHECK (pending IN (0, 1));
CREATE INDEX trust_manifests_pending ON trust_manifests (seq) WHERE pending = 1;`))
}
