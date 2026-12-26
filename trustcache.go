package gmcpkg

// The manager's saved trust list, one file for each root, verified once and kept until something it rests on changes.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"time"
)

// trustCacheLife bounds how long a verified bundle is taken as read: a revocation dated ahead comes due.
const trustCacheLife = time.Hour

type trustCache struct {
	file        os.FileInfo
	root        string
	rootVersion int
	sequence    int
	hash        string
	revocations string // the hash of what was revoked before the bundle was read
	at          time.Time
	expired     bool
	set         *TrustSet
	err         error
	learned     Revocations // what was revoked after it was read
}

func (m *Manager) trustFile(root string) string { return m.path("trust-" + root[:16] + ".tar.zst") }

func (e *trustCache) good(file os.FileInfo, c *Client, mem *TrustMemory, revocations string) bool {
	f, now := mem.floor(), c.Now()
	return e != nil && os.SameFile(e.file, file) && e.file.Size() == file.Size() && e.file.ModTime().Equal(file.ModTime()) &&
		e.root == c.Chain.ID() && e.rootVersion == c.Chain.latest.Version && e.sequence == f.Sequence && e.hash == f.Hash &&
		e.revocations == revocations && !now.Before(e.at) && now.Sub(e.at) < trustCacheLife &&
		(e.set == nil || e.expired == e.set.Expired(now))
}

// loadSavedTrust gives a client the last accepted list, which serves offline. One that is missing or does not verify
// is kept as the client's problem and counts as expired.
func (m *Manager) loadSavedTrust(c *Client) {
	key, mem := memoryOf(&c.State, c.Chain)
	if key == "" {
		key = c.Chain.ID()
	}
	name := m.trustFile(key)
	info, err := os.Stat(name)
	if err != nil {
		switch {
		case !errors.Is(err, fs.ErrNotExist):
			c.problem = "the saved trust list cannot be read: " + err.Error()
		case mem != nil && mem.Sequence > 0:
			c.problem = "the saved trust list is missing"
		}
		return
	}
	before, err := json.Marshal(c.Revocations())
	if err != nil {
		c.problem = err.Error()
		return
	}
	revocations := Hash(before)

	m.trustMu.Lock()
	defer m.trustMu.Unlock()
	e := m.trusted
	if !e.good(info, c, mem, revocations) {
		m.trustReads++
		f := mem.floor()
		e = &trustCache{file: info, root: c.Chain.ID(), rootVersion: c.Chain.latest.Version, sequence: f.Sequence, hash: f.Hash,
			revocations: revocations, at: c.Now()}
		var b []byte
		if b, e.err = readLocal(name, maxTrustBundle); e.err == nil {
			e.set, e.err = OpenTrust(c.Chain, c.Revocations(), b, c.Now(), f)
		}
		e.learned = maps.Clone(c.Revocations())
		e.expired = e.set != nil && e.set.Expired(c.Now())
		m.trusted = e
	}
	for k, v := range e.learned {
		c.Revocations().merge(k, v)
	}
	if e.err != nil {
		c.problem = "the saved trust list cannot be used: " + e.err.Error()
		return
	}
	c.adopt(e.set)
}

// Client is a client with what this manager has accepted: the roots, the revocations and the trust list. What it
// learns afterwards is its own and is not saved.
func (m *Manager) Client() (*Client, error) {
	d, err := m.load()
	if err != nil {
		return nil, err
	}
	return m.newClient(d)
}

// TrustState reports the roots, the trust list, names and revocations the manager goes by.
func (m *Manager) TrustState() (TrustState, error) {
	c, err := m.Client()
	if err != nil {
		return TrustState{}, err
	}
	return c.TrustState(), nil
}

// AcceptName is the player agreeing to a moved name (see Client.AcceptName). Only the player may cause this.
func (m *Manager) AcceptName(namespace, keyID string) error {
	return m.update(func(d *disk) error {
		chain, err := m.chain(d)
		if err != nil {
			return err
		}
		c := NewClient(chain, m.cfg.Platform, m.cfg.Version)
		c.State = d.Client
		return c.AcceptName(namespace, keyID)
	})
}

// ForgetRoot drops what is remembered of a root (see Client.ForgetRoot), with its saved list.
func (m *Manager) ForgetRoot(id string) error {
	return m.update(func(d *disk) error {
		c := NewClient(nil, m.cfg.Platform, m.cfg.Version)
		c.State = d.Client
		if err := c.ForgetRoot(id); err != nil {
			return err
		}
		m.trustMu.Lock()
		m.trusted = nil
		m.trustMu.Unlock()
		if len(id) >= 16 {
			if err := os.Remove(m.trustFile(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		return nil
	})
}
