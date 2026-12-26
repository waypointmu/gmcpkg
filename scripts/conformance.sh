#!/bin/bash
# Publishes a repository with throwaway keys and checks every record it wrote against the
# standard's own schemas and reference checker. Needs the spec beside this repository,
# python3 and jsonschema.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
spec="${GMCPKG_SPEC:-$here/../gmcpkg-std}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GOWORK=off GMCPKG_PASSPHRASE="throwaway-test-passphrase"
(cd "$here" && go build -o "$work/gmcpkg" ./cmd/gmcpkg)
cd "$work"
g=./gmcpkg
$g keygen -out root.key >/dev/null
$g keygen -out everyday.key >/dev/null
$g keygen -out community.key >/dev/null
$g root -key root.key -namespaces 'c/waypointmu/*' -out root-1.json
# c/ names are a community's: the release signer stands under its certificate
$g certify -key root.key -root root-1.json -role intermediate -subject community.key -namespaces 'c/waypointmu/*' -attestations sole -rights publish -out community.json
$g certify -key community.key -root root-1.json -issuer-cert community.json -subject everyday.key -namespaces 'c/waypointmu/*' -out cert.json
$g certify -key root.key -root root-1.json -role repository -subject everyday.key -namespaces 'c/waypointmu/*' -out repocert.json
mkdir -p src/lib
echo 'return {}' > src/lib/cairn.lua
cat > src/mudpackage.json <<'J'
{"format":1,"id":"c/waypointmu/cairn-lua","kind":"library","version":"1.0.0","title":"cairn",
 "targets":[{"platform":"mudlet","versions":">=4.17"}],
 "provides":[{"id":"cairn","lang":"lua","version":"1.0.0","module":"lib/cairn.lua"}]}
J
$g pack -key everyday.key -cert cert.json,community.json -dir src -out cairn.mudcpk
$g repo -key everyday.key -cert repocert.json -root root-1.json -id c/waypointmu/main -namespaces 'c/waypointmu/*' \
   -sequence 1 -out repo cairn.mudcpk
$g verify -root root-1.json cairn.mudcpk
python3 "$spec/tools/check_package.py" cairn.mudcpk >/dev/null
unzip -q cairn.mudcpk signatures/author.json -d x
python3 - "$spec" "$here/testdata/trust2" <<'P'
import glob, json, sys
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
spec, vectors = sys.argv[1], sys.argv[2]
docs = {p.split("/")[-1][:-len(".schema.json")]: json.load(open(p)) for p in glob.glob(spec + "/schemas/*.schema.json")}
reg = Registry().with_resources([(d["$id"], Resource.from_contents(d)) for d in docs.values()])
checks = [("root", "root-1.json"), ("certificate", "cert.json"), ("certificate", "community.json"), ("certificate", "repocert.json"), ("signature", "x/signatures/author.json"),
          ("repo", "repo/repo.json"), ("repo-signature", "repo/repo.sig.json"), ("index", "repo/index.json"),
          ("revocations", "repo/revocations.json"), ("root", "repo/root/1.json")]
checks += [("item", p) for p in glob.glob("repo/items/*/*/*/*/item.json")]
checks += [("releases", p) for p in glob.glob("repo/items/*/*/*/*/releases.json")]
# the trust records among the test vectors: only those meant to be accepted
def some(name, pattern):
    found = sorted(glob.glob(vectors + "/" + pattern))
    if not found:
        sys.exit("no test vector matches " + pattern)
    return [(name, p) for p in found]
for name, pattern in [("root", "root/1.json"), ("trust-list", "repo/trust/list.json"),
                      ("trust-list-signature", "repo/trust/list.sig.json"), ("names", "repo/trust/names.json"),
                      ("key-revocations", "repo/trust/revocations.json"), ("certificate-path", "repo/trust/certs/*.json"),
                      ("notarization", "repo/trust/notary/*.json"), ("review", "repo/trust/scans/*.json"),
                      ("certificate-path", "cases/delegate-under-root.json"), ("certificate-path", "cases/delegate-of-author.json"),
                      ("request", "cases/request.json"), ("login", "cases/login.json"),
                      ("conversion", "cases/conversion.json"), ("certificate-path", "cases/converter.json"),
                      ("request", "cases/request-converter.json")]:
    checks += some(name, pattern)
# every certificate in those paths on its own, the delegates among them
singles = [(p, c) for name, p in checks if name == "certificate-path" for c in json.load(open(p))["path"]]
if not any(c["role"] == "delegate" for _, c in singles):
    sys.exit("no delegate certificate among the vectors")
bad = 0
for p, c in singles:
    for e in Draft202012Validator(docs["certificate"], registry=reg).iter_errors(c):
        print("FAIL", p, e.message[:160]); bad += 1
for name, path in checks:
    for e in Draft202012Validator(docs[name], registry=reg).iter_errors(json.load(open(path))):
        print("FAIL", path, e.message[:160]); bad += 1
print(f"{len(checks)} records checked against the spec schemas, {bad} problem(s)")
sys.exit(1 if bad else 0)
P
