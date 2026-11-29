package migrations

func init() {
	// A restore holds every managed account until its broker reconciles it (spec §3.7, §9.4 rule 3).
	registry = append(registry, dialects(303, "kyguard_reconcile_hold", `
ALTER TABLE accounts ADD COLUMN reconcile_pending INTEGER NOT NULL DEFAULT 0 CHECK (reconcile_pending IN (0, 1));`))
}
