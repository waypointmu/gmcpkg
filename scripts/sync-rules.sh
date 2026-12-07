#!/bin/sh
# Copy the standard's rules.json into the code that reads it.
here="$(cd "$(dirname "$0")/.." && pwd)"
cp "${GMCPKG_SPEC:-$here/../gmcpkg-std}/rules.json" "$here/rules.json"
