#!/usr/bin/env bash
set -euo pipefail

echo "=== Bootstrapping firmarpdfcertificado ==="

if [ -d "/data/data/com.termux/files/usr/bin" ]; then
  export PATH="/data/data/com.termux/files/usr/bin:$PATH"
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "1. Checking Node & NPM..."
node --version
npm --version

echo "2. Installing dependencies..."
npm ci || npm install

echo "3. Building project..."
npm run build

echo "=== Bootstrap & Build Complete! ==="
