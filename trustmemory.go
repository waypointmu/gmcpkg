package gmcpkg

// What a client remembers of each root's trust list, and what a program may show of it: kept apart for each root,
// so a data folder that moves to another root does not hold the new one to the old one's history.

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
)

// TrustMemory is what a client holds for one root: what was accepted of its trust list, so that an older or rewritten
// one is refused and a name that moves to another key is shown, and what has been revoked under it.
type TrustMemory struct {
	Roots     []string          `json:"roots"` // the hashes of the root versions this belongs to
	Sequence  int               `json:"sequence,omitempty"`
	Hash      string            `json:"hash,omitempty"`
	Generated string            `json:"generated,omitempty"`
	Seen      map[string]string `json:"first_seen,omitempty"`
	// Signer, ListNames, Earlier and NotBefore are the rest of the list floor (TrustFloor).
	Signer     string            `json:"signer,omitempty"`
	ListNames  map[string]string `json:"list_names,omitempty"`
	Earlier    []TrustFloor      `json:"earlier,omitempty"`
	NotBefore  string            `json:"not_before,omitempty"`
	Names      map[string]string `json:"names,omitempty"`       // namespace -> key id
	NamesMoved map[string]string `json:"names_moved,omitempty"` // namespace -> the key it was taken from, until accepted
	// Revocations are only ever added to.
	Revocations Revocations `json:"revocations,omitempty"`
	// Blocks are the latest word seen on each blocked original, so a list that lost one does not lift it.
	Blocks Blocks `json:"blocks,omitempty"`
}

// empty reports that nothing is remembered.
func (m *TrustMemory) empty() bool {
	return m.Sequence == 0 && m.NotBefore == "" && len(m.Names) == 0 && len(m.Revocations) == 0 && len(m.Blocks) == 0
}

func (m *TrustMemory) floor() TrustFloor {
	if m == nil {
		return TrustFloor{}
	}
	return TrustFloor{Sequence: m.Sequence, Hash: m.Hash, Generated: m.Generated, Seen: m.Seen,
		Signer: m.Signer, Names: m.ListNames, Earlier: m.Earlier, NotBefore: m.NotBefore}
}

func (m *TrustMemory) clone() *TrustMemory {
	n := *m
	n.Roots, n.Seen, n.Names, n.NamesMoved = slices.Clone(m.Roots), maps.Clone(m.Seen), maps.Clone(m.Names), maps.Clone(m.NamesMoved)
	n.Revocations = maps.Clone(m.Revocations)
	n.Blocks = maps.Clone(m.Blocks)
	n.ListNames, n.Earlier = maps.Clone(m.ListNames), slices.Clone(m.Earlier)
	return &n
}

func (m *TrustMemory) equal(o *TrustMemory) bool {
	return o != nil && m.Sequence == o.Sequence && m.Hash == o.Hash && m.Generated == o.Generated && slices.Equal(m.Roots, o.Roots) &&
		maps.Equal(m.Seen, o.Seen) && maps.Equal(m.Names, o.Names) && maps.Equal(m.NamesMoved, o.NamesMoved) &&
		maps.Equal(m.Revocations, o.Revocations) && maps.Equal(m.Blocks, o.Blocks) && m.Signer == o.Signer && m.NotBefore == o.NotBefore &&
		reflect.DeepEqual(m.ListNames, o.ListNames) && reflect.DeepEqual(m.Earlier, o.Earlier)
}

func (m *TrustMemory) setFloor(f TrustFloor) {
	m.Sequence, m.Hash, m.Generated, m.Seen = f.Sequence, f.Hash, f.Generated, f.Seen
	m.Signer, m.ListNames, m.Earlier, m.NotBefore = f.Signer, f.Names, f.Earlier, f.NotBefore
}

// discard forgets what was learned from lists of a key that revs shows as compromised (TrustFloor.Without), names
// and moves among it.
func (m *TrustMemory) discard(revs Revocations, now time.Time) {
	f, dropped := m.floor().Without(revs, now)
	if !dropped {
		return
	}
	m.setFloor(f)
	m.Names = f.names()
	moved := maps.Clone(m.NamesMoved)
	maps.DeleteFunc(moved, func(ns, first string) bool {
		known := slices.ContainsFunc(append([]TrustFloor{f}, f.Earlier...), func(l TrustFloor) bool { return l.Names[ns] == first })
		return !known || m.Names[ns] == "" || m.Names[ns] == first
	})
	m.NamesMoved = moved
}

// memoryOf is the key and memory of the chain's root: the one it is filed under, or one of the same lineage. Both are
// empty when there is none. With no root it is what is held under "".
//
// Two chains are the same root only when they share a root version document (the hash that previous_sha256 names).
// Sharing a key is not enough: anyone can list another's public key in a root of their own.
func memoryOf(s *State, c *Chain) (string, *TrustMemory) {
	if c == nil {
		return "", s.Anchors[""]
	}
	if m := s.Anchors[c.ID()]; m != nil {
		return c.ID(), m
	}
	for _, k := range sortedKeys(s.Anchors) {
		if m := s.Anchors[k]; m != nil && sameLineage(c.ids, m.Roots) {
			return k, m
		}
	}
	return "", nil
}

func sameLineage(a, b []string) bool {
	return slices.ContainsFunc(a, func(id string) bool { return slices.Contains(b, id) })
}

// memory is the memory of the client's root, made when there is none.
func (c *Client) memory() *TrustMemory {
	key, m := memoryOf(&c.State, c.Chain)
	if m == nil {
		key, m = c.Chain.ID(), &TrustMemory{}
		if c.State.Anchors == nil {
			c.State.Anchors = map[string]*TrustMemory{}
		}
		c.State.Anchors[key] = m
	}
	if c.Chain != nil && !slices.Equal(m.Roots, c.Chain.ids) {
		m.Roots = slices.Compact(slices.Sorted(slices.Values(append(m.Roots, c.Chain.ids...))))
	}
	return m
}

// Revocations is what is revoked under the client's root, and may be added to (Revocations.Add). One root's
// revocations say nothing under another.
func (c *Client) Revocations() Revocations {
	m := c.memory()
	if m.Revocations == nil {
		m.Revocations = Revocations{}
	}
	return m.Revocations
}

// mergeAnchors folds into now what an operation changed: revocations add up, the higher list wins, and nothing it did
// not touch is put back.
func mergeAnchors(now *State, before, after map[string]*TrustMemory, at time.Time) {
	for k, a := range after {
		if a == nil || a.equal(before[k]) || before[k] == nil && a.empty() {
			continue
		}
		cur := now.Anchors[k]
		n := a.clone()
		if cur != nil {
			revs := maps.Clone(cur.Revocations)
			if revs == nil {
				revs = Revocations{}
			}
			for key, r := range a.Revocations {
				revs.merge(key, r)
			}
			// drop what either side learned from a compromised list key, or the higher floor would bring it back
			theirs := cur.clone()
			n.discard(revs, at)
			theirs.discard(revs, at)
			if n.Sequence < theirs.Sequence {
				n = theirs
			}
			n.Roots = slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(a.Roots), cur.Roots...))))
			n.Revocations = revs
			for _, b := range cur.Blocks {
				if n.Blocks == nil {
					n.Blocks = Blocks{}
				}
				n.Blocks.Add(b)
			}
		}
		if now.Anchors == nil {
			now.Anchors = map[string]*TrustMemory{}
		}
		now.Anchors[k] = n
	}
}

// adopt makes an accepted list the one the client goes by and remembers it under its root.
func (c *Client) adopt(t *TrustSet) {
	m := c.memory()
	f := t.Floor()
	m.discard(c.Revocations(), c.Now())
	c.Trust, c.trustRoot, c.problem = t, c.Chain.ID(), ""
	m.setFloor(f)
	for _, b := range t.Blocks {
		if m.Blocks == nil {
			m.Blocks = Blocks{}
		}
		m.Blocks.Add(b)
	}
	if m.Names == nil {
		m.Names = map[string]string{}
	}
	for ns, holder := range t.Names {
		old := m.Names[ns]
		m.Names[ns] = holder
		switch first, moved := m.NamesMoved[ns]; {
		case moved && first == holder: // it moved back
			delete(m.NamesMoved, ns)
		case !moved && old != "" && old != holder:
			if m.NamesMoved == nil {
				m.NamesMoved = map[string]string{}
			}
			m.NamesMoved[ns] = old
		}
	}
}

// AcceptName is the player agreeing, after being shown it, that a name now belongs to keyID. keyID is the holder that
// was shown: a name that has moved again since is not accepted.
func (c *Client) AcceptName(namespace, keyID string) error {
	_, m := memoryOf(&c.State, c.Chain)
	if m == nil || m.NamesMoved[namespace] == "" {
		return fmt.Errorf("the name %s has not moved", namespace)
	}
	if m.Names[namespace] != keyID {
		return fmt.Errorf("the name %s belongs to the key %s, not %s", namespace, m.Names[namespace], keyID)
	}
	delete(m.NamesMoved, namespace)
	return nil
}

// ForgetRoot drops what is remembered of a root (TrustState.Remembered): its list and repository floors, first_seen
// times, names and revocations. It gives up the refusal of older lists for that root, so only the player may ask
// for it.
func (c *Client) ForgetRoot(id string) error {
	if c.State.Anchors[id] == nil {
		return errors.New("nothing is remembered of that root")
	}
	delete(c.State.Anchors, id)
	maps.DeleteFunc(c.State.Sequences, func(k string, _ int) bool { return strings.HasPrefix(k, id+"|") })
	if c.trustRoot == id {
		c.Trust, c.trustRoot = nil, ""
	}
	return nil
}

// TrustState is what the client trusts, for a program to show.
type TrustState struct {
	Roots      []RootState      `json:"roots"`          // the chain in use, oldest first; empty: nothing is certified
	Root       string           `json:"root,omitempty"` // the id its list is remembered under
	List       ListState        `json:"list"`
	Names      []NameState      `json:"names"`
	Revoked    []RevokedState   `json:"revoked"`
	Remembered []RememberedRoot `json:"remembered"`
}

// RootState is one root version.
type RootState struct {
	Version   int      `json:"version"`
	SHA256    string   `json:"sha256"`
	KeyIDs    []string `json:"key_ids"`
	ValidFrom string   `json:"valid_from"`
	Expires   string   `json:"expires"`
	Reserved  []string `json:"reserved_namespaces"`
}

// ListState is the trust list.
type ListState struct {
	Accepted  bool      `json:"accepted"` // one has been accepted for this root
	Sequence  int       `json:"sequence,omitempty"`
	Generated time.Time `json:"generated"`
	Expires   time.Time `json:"expires"`
	// Expired: nothing runs on a certificate without asking. A list that is missing or unusable counts as expired.
	Expired bool   `json:"expired"`
	Problem string `json:"problem,omitempty"`
}

// NameState is who holds a name. MovedFrom is set until the player accepts the change.
type NameState struct {
	Namespace string `json:"namespace"`
	KeyID     string `json:"key_id"`
	MovedFrom string `json:"moved_from,omitempty"`
}

// RevokedState is one revocation. By is "root" or the key id of the certifier above it.
type RevokedState struct {
	KeyID     string `json:"key_id"`
	Reason    string `json:"reason"`
	Effective string `json:"effective_time"`
	By        string `json:"by"`
	Origin    bool   `json:"origin,omitempty"` // a game's own key
}

// RememberedRoot is a root whose list is remembered.
type RememberedRoot struct {
	ID       string `json:"id"`
	Sequence int    `json:"sequence"`
	Current  bool   `json:"current"`
}

// TrustState reports roots, the list, names and revocations as this client has them.
func (c *Client) TrustState() TrustState {
	s := TrustState{Roots: []RootState{}, Names: []NameState{}, Revoked: []RevokedState{}, Remembered: []RememberedRoot{}}
	current, m := memoryOf(&c.State, c.Chain)
	if c.Chain != nil {
		s.Root = c.Chain.ID()
		if current != "" {
			s.Root = current
		}
		for i, v := range slices.Sorted(maps.Keys(c.Chain.versions)) {
			r := c.Chain.versions[v]
			state := RootState{Version: v, SHA256: c.Chain.ids[i], ValidFrom: r.ValidFrom, Expires: r.Expires, Reserved: slices.Clone(r.Reserved)}
			for _, k := range r.Keys {
				state.KeyIDs = append(state.KeyIDs, k.ID)
			}
			s.Roots = append(s.Roots, state)
		}
		s.List.Accepted = m != nil && m.Sequence > 0
		if s.List.Accepted {
			s.List.Sequence = m.Sequence
		}
		t := c.trustView()
		s.List.Expired, s.List.Problem = t.Expired(c.Now()), c.problem
		if !t.absent {
			s.List.Sequence, s.List.Generated, s.List.Expires = t.Sequence, t.Generated, t.Expires
		} else if s.List.Problem == "" && s.List.Accepted {
			s.List.Problem = "the trust list accepted before is not to hand"
		}
	}
	if m != nil {
		for _, ns := range sortedKeys(m.Names) {
			s.Names = append(s.Names, NameState{Namespace: ns, KeyID: m.Names[ns], MovedFrom: m.NamesMoved[ns]})
		}
	}
	seen := map[RevokedState]bool{}
	var revs Revocations
	if m != nil {
		revs = m.Revocations
	}
	for _, k := range sortedKeys(revs) {
		r := revs[k]
		target, _, _ := strings.Cut(strings.TrimPrefix(k, "origin:"), "@")
		e := RevokedState{KeyID: target, Reason: r.Reason, Effective: r.Effective, By: r.Authorizer, Origin: strings.HasPrefix(k, "origin:")}
		if !seen[e] {
			seen[e] = true
			s.Revoked = append(s.Revoked, e)
		}
	}
	for _, k := range sortedKeys(c.State.Anchors) {
		if k == "" || c.State.Anchors[k].empty() {
			continue
		}
		s.Remembered = append(s.Remembered, RememberedRoot{ID: k, Sequence: c.State.Anchors[k].Sequence, Current: k == current})
	}
	return s
}
