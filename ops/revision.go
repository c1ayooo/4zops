package ops

// CheckRevision reports ErrConflict when the revision a caller based an update
// on no longer matches the stored revision (optimistic concurrency). The
// ledger owns storage and revision increments; this rule is the part that
// belongs to the protocol library.
func CheckRevision(stored, expected int64) error {
	if stored != expected {
		return ErrConflict
	}
	return nil
}
