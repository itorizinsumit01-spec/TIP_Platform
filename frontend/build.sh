#!/bin/sh
# Bundles the dashboard into ../tip/static. Needs esbuild + react (see README: make frontend).
set -e
cd "$(dirname "$0")"
OUT=../tip/static
rm -rf "$OUT"; mkdir -p "$OUT/assets"
ES="${ESBUILD:-$(command -v esbuild || echo ./node_modules/.bin/esbuild)}"
NODE_PATH="${NODE_PATH:-$PWD/node_modules}" "$ES" src/main.jsx --bundle --minify --sourcemap \
  --jsx=automatic --target=es2020 --loader:.js=jsx --define:process.env.NODE_ENV='"production"' \
  --outfile="$OUT/assets/main.js" --log-level=warning
cp index.html "$OUT/index.html"
echo "built $(du -sh "$OUT" | cut -f1)"
