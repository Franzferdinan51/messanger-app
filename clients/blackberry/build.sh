#!/bin/sh
#
# QuackBerry typecheck/build helper.
#
# If javac is available, typecheck the real sources against the minimal
# CLDC stubs in test/stubs (plain javac has no CLDC library; the stubs
# declare only the members QuackBerry calls). If javac is missing, print
# a notice and exit 0 gracefully - no downloads, no silent failures.
#
set -u
# Parameter expansion only (no dirname binary) so an empty or odd PATH still
# reaches the graceful-skip branch cleanly.
here=${0%/*}
[ "$here" = "$0" ] && here=.
cd "$here" 2>/dev/null || true

if command -v javac >/dev/null 2>&1; then
    mkdir -p build
    # Plain javac, no -Xlint flags: QuackBerry avoids raw java.util.Vector
    # (array-based holders are used instead), so the typecheck is silent on
    # host JDKs as well as on CLDC.
    if javac -d build -sourcepath "src:test/stubs" src/*.java; then
        echo "QuackBerry typecheck OK"
        exit 0
    else
        echo "QuackBerry typecheck FAILED"
        exit 1
    fi
else
    echo "javac not found - skipping typecheck"
    exit 0
fi
