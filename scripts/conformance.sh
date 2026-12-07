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
$g root -key root.key -namespaces 'waypointmu/*' -out root-1.json
$g certify -key root.key -root root-1.json -subject everyday.key -namespaces 'waypointmu/*' -out cert.json
mkdir -p src/lib
echo 'return {}' > src/lib/cairn.lua
cat > src/mudpackage.json <<'J'
{"format":1,"id":"waypointmu/cairn-lua","kind":"library","version":"1.0.0","title":"cairn",
 "targets":[{"platform":"mudlet","versions":">=4.17"}],
 "provides":[{"id":"cairn","lang":"lua","version":"1.0.0","module":"lib/cairn.lua"}]}
J
$g pack -key everyday.key -cert cert.json -dir src -out cairn.mudcpk
$g revoke -key root.key -target "$(printf '0%.0s' {1..64})" -out revocation.json
$g repo -key everyday.key -cert cert.json -root root-1.json -id waypointmu/main -namespaces 'waypointmu/*' \
   -sequence 1 -revocations revocation.json -out repo cairn.mudcpk
$g verify -root root-1.json cairn.mudcpk
python3 "$spec/tools/check_package.py" cairn.mudcpk >/dev/null
unzip -q cairn.mudcpk signatures/author.json -d x
python3 - "$spec" <<'P'
import glob, json, sys
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
spec = sys.argv[1]
docs = {p.split("/")[-1][:-len(".schema.json")]: json.load(open(p)) for p in glob.glob(spec + "/schemas/*.schema.json")}
reg = Registry().with_resources([(d["$id"], Resource.from_contents(d)) for d in docs.values()])
checks = [("root", "root-1.json"), ("certificate", "cert.json"), ("signature", "x/signatures/author.json"),
          ("repo", "repo/repo.json"), ("repo-signature", "repo/repo.sig.json"), ("index", "repo/index.json"),
          ("revocations", "repo/revocations.json"), ("root", "repo/root/1.json")]
checks += [("item", p) for p in glob.glob("repo/items/*/*/*/item.json")]
checks += [("releases", p) for p in glob.glob("repo/items/*/*/*/releases.json")]
bad = 0
for name, path in checks:
    for e in Draft202012Validator(docs[name], registry=reg).iter_errors(json.load(open(path))):
        print("FAIL", path, e.message[:160]); bad += 1
print(f"{len(checks)} records checked against the spec schemas, {bad} problem(s)")
sys.exit(1 if bad else 0)
P
