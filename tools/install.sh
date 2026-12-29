#!/usr/bin/env bash
# Puts the program into ~/.local, without administrator rights.
set -euo pipefail
cd "$(dirname "$0")"
install -Dm755 bin/mihenk "$HOME/.local/bin/mihenk"
echo "mihenk is in $HOME/.local/bin. For Claude Code:"
echo "  claude plugin marketplace add Can-5/mihenk && claude plugin install mihenk@mihenk"
