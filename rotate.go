package gmcpkg

import (
	"errors"
	"fmt"
	"time"
)

// Rotate has an old author key hand over to a new one (document 12, section 7). The record
// travels as signatures/rotation.json (see PackWith). It carries the old public key as well as
// its id: the schema requires it, and a host that pinned only the id needs it to verify.
func Rotate(old Key, newPublic string, now time.Time) (Object, error) {
	_, id, err := ParsePublic(newPublic)
	if err != nil {
		return nil, err
	}
	if id == old.ID() {
		return nil, errors.New("a rotation needs a different new key")
	}
	o := Object{"record": "rotation", "scheme": "ed25519", "key_id": old.ID(), "public_key": old.Public(),
		"new_public_key": newPublic, "signed_at": stamp(now)}
	return o, old.signOne("rotation", o)
}

// KeyChangedError says a package is signed by a key other than the one pinned for its source
// and id, with no rotation record from the old key. The player may accept the new key.
type KeyChangedError struct {
	Origin, ID, Old, New string
}

func (e *KeyChangedError) Error() string {
	return fmt.Sprintf("%s is signed by a new key; the player must accept it again", e.ID)
}

// rotated reports whether the package carries the old key's hand-over to the new one. A record
// that is present and wrong rejects the package; one from some other key just does not apply.
func rotated(p *Package, revs Revocations, oldID, newID string, now time.Time) (bool, error) {
	rec, ok := p.Records["rotation"]
	if !ok {
		return false, nil
	}
	return handOver(rec, revs, oldID, newID, now)
}

// handOver checks one rotation record, from a package or a repository.
func handOver(rec Object, revs Revocations, oldID, newID string, now time.Time) (bool, error) {
	public, _ := rec["public_key"].(string)
	_, id, err := ParsePublic(public)
	if err != nil {
		return false, fmt.Errorf("rotation record: %w", err)
	}
	if rec["record"] != "rotation" || rec["scheme"] != "ed25519" || rec["key_id"] != id {
		return false, errors.New("rotation record is malformed")
	}
	if err := verifyOne("rotation", rec, public); err != nil {
		return false, err
	}
	next, _ := rec["new_public_key"].(string)
	_, nextID, err := ParsePublic(next)
	if err != nil {
		return false, fmt.Errorf("rotation record: %w", err)
	}
	if id != oldID || nextID != newID {
		return false, nil
	}
	signed, err := parseTime(fmt.Sprint(rec["signed_at"]))
	if err != nil || signed.After(now.Add(24*time.Hour)) {
		return false, errors.New("rotation record has a bad signing time")
	}
	if r, ok := revs[oldID]; ok {
		at, err := parseTime(r.Effective)
		if err != nil || r.Reason == "compromised" || !signed.Before(at) {
			return false, fmt.Errorf("the old key is revoked (%s); its hand-over does not count", r.Reason)
		}
	}
	return true, nil
}
