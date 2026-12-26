package gmcpkg

// Blocking converted packages (document XIX). The authors of an original are outside this system of trust and cannot
// be revoked, so the original is blocked instead, by its hash: every conversion of it, made before or after.

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What a block record does.
const (
	ActionBlock   = "block"
	ActionUnblock = "unblock"
)

// Block is one signed word on an original. KeyID is the signer; "" for the root, and then Root is set. Root is
// never part of a signed record: it is kept so that what a client remembers still says whose word it was.
type Block struct {
	Format    int    `json:"format"`
	Source    string `json:"source"`
	SourceSHA string `json:"source_sha256"`
	Action    string `json:"action"`
	Reason    string `json:"reason"`
	Time      string `json:"time"`
	KeyID     string `json:"-"`
	Root      bool   `json:"root,omitempty"`
}

func (b Block) check() error {
	switch {
	case b.Format != 1, b.Source != SourceMudlet && b.Source != SourceMudForge, !sha256Hex.MatchString(b.SourceSHA),
		b.Action != ActionBlock && b.Action != ActionUnblock, chars(b.Reason) > 300:
		return errors.New("a block names the source, the original by SHA-256, block or unblock, and a short reason")
	}
	return nil
}

// Blocks holds the latest word on each original, by source and hash.
type Blocks map[string]Block

// rootWord marks the entry that keeps the root's own latest word on an original, beside the latest word of anyone.
const rootWord = "#root"

// Add keeps b if it is newer than what is held of its original. At the same moment, blocking wins. The root's word is
// kept apart as well: what the root blocked only the root lifts.
func (bs Blocks) Add(b Block) {
	key := b.Source + "/" + b.SourceSHA
	if b.Root {
		bs.keep(key+rootWord, b)
	}
	bs.keep(key, b)
}

func (bs Blocks) keep(key string, b Block) {
	if old, ok := bs[key]; ok && (b.Time < old.Time || b.Time == old.Time && b.Action != ActionBlock) {
		return
	}
	bs[key] = b
}

// RootBlocked reports whether the root's own latest word on an original is a block.
func (bs Blocks) RootBlocked(source, sha string) (Block, bool) {
	b, ok := bs[source+"/"+sha+rootWord]
	return b, ok && b.Action == ActionBlock
}

// Blocked reports whether an original is blocked: the root says so, or the latest word does.
func (bs Blocks) Blocked(source, sha string) (Block, bool) {
	if b, ok := bs.RootBlocked(source, sha); ok {
		return b, true
	}
	b, ok := bs[source+"/"+sha]
	return b, ok && b.Action == ActionBlock
}

// NewBlock builds the unsigned record. path is the signer's certificate path; empty means the root. Sign it with
// SignObject(key, SigBlock, o) under a path, and with AddRootSignature once for each root key without one.
func NewBlock(b Block, path []Object) (Object, error) {
	b.Format = 1
	if err := b.check(); err != nil {
		return nil, err
	}
	o, err := object(b)
	if err != nil {
		return nil, err
	}
	if len(path) > 0 {
		o["path"] = objectList(path)
	}
	return o, nil
}

// AddRootSignature adds one root key's signature to a block that carries no certificate.
func AddRootSignature(root Key, o Object) error { return root.signMany(SigBlock, o) }

// VerifyBlock checks a block record and that its signer may block: the root, or a community or its web key whose
// certificate holds the right "block". Staff, device and delegate keys may not.
func VerifyBlock(c *Chain, revs Revocations, o Object, now time.Time) (Block, error) {
	var b Block
	if err := only(o, "format", "source", "source_sha256", "action", "reason", "time", "path", "sigs"); err != nil {
		return b, err
	}
	if err := decode(o, &b); err != nil {
		return b, &CertificateError{CertMalformed, err}
	}
	if err := b.check(); err != nil {
		return b, &CertificateError{CertMalformed, err}
	}
	if c == nil {
		return b, certErr(CertNoRoot, "no root is built in")
	}
	if at, err := parseTime(b.Time); err != nil || at.After(now.Add(clockSkew)) {
		return b, certErr(CertMalformed, "a block has a bad time")
	}
	if _, signed := o["path"]; !signed {
		err := error(certErr(CertBadSignature, "a block with no certificate is the root's"))
		for v := c.latest.Version; v > 0 && err != nil; v-- {
			root, ok := c.versions[v]
			if !ok {
				continue
			}
			var keys map[string]ed25519.PublicKey
			if keys, err = root.keyMap(); err == nil {
				err = verifyThreshold(SigBlock, o, keys, root.Threshold)
			}
		}
		if err != nil {
			return b, &CertificateError{CertBadSignature, err}
		}
		b.Root = true
		return b, nil
	}
	path := paths(o)
	if len(path) == 0 {
		return b, certErr(CertMalformed, "a block carries its signer's certificate")
	}
	role, _ := path[0]["role"].(string)
	if !slices.Contains([]string{RoleIntermediate, RoleWeb}, role) {
		return b, certErr(CertWrongRole, "a %s key cannot block", role)
	}
	cert, err := recordSigner(c, revs, role, SigBlock, o, b.Time, now)
	if err != nil {
		return b, err
	}
	if !slices.Contains(cert.Scope.Rights, RightBlock) {
		return b, certErr(CertScope, "the signer's certificate does not hold the right %q", RightBlock)
	}
	b.KeyID = cert.KeyID
	return b, nil
}

// BlockFileName is where a block goes on the trust list.
func BlockFileName(o Object) (string, error) {
	sha, _ := o["source_sha256"].(string)
	when, _ := o["time"].(string)
	at, err := parseTime(when)
	if err != nil || !sha256Hex.MatchString(sha) {
		return "", errors.New("not a block record")
	}
	who := "root"
	if p := paths(o); len(p) > 0 {
		who, _ = p[0]["key_id"].(string)
	}
	return "blocks/" + sha + "." + strconv.FormatInt(at.Unix(), 10) + "." + who + ".json", nil
}

// Blocks is what the client knows to be blocked: from the list it goes by and from what it has seen before.
func (c *Client) Blocks() Blocks {
	out := Blocks{}
	if c.Chain == nil {
		return out
	}
	if t := c.trustView(); t != nil {
		for _, b := range t.Blocks {
			out.Add(b)
		}
	}
	if _, m := memoryOf(&c.State, c.Chain); m != nil {
		for _, b := range m.Blocks {
			out.Add(b)
		}
	}
	return out
}

// blockedPackage reports a converted package of a blocked original: by the hash its conversion record names, or with
// no record by the 8 characters of it in the id.
func (c *Client) blockedPackage(p *Package) (Block, bool) {
	parts := strings.Split(p.Manifest.ID, "/")
	if len(parts) != 3 || parts[0] != KindConverted {
		return Block{}, false
	}
	sha, _ := p.Records[recordConversion]["source_sha256"].(string)
	suffix := parts[2][strings.LastIndex(parts[2], "-")+1:]
	for _, b := range c.Blocks() {
		if b.Action == ActionBlock && b.Source == parts[1] && (b.SourceSHA == sha || sha == "" && strings.HasPrefix(b.SourceSHA, suffix)) {
			return b, true
		}
	}
	return Block{}, false
}
