#!/usr/bin/env sh
# Install claude-guard as a Claude Code hook.
#   ./install.sh            for your user   (~/.claude)
#   ./install.sh --project  for this repo   (./.claude)
set -eu

RAW="https://raw.githubusercontent.com/velutinous/claude-guard/main/guard.mjs"
BASE="$HOME/.claude"
[ "${1:-}" = "--project" ] && BASE="$(pwd)/.claude"

command -v node >/dev/null 2>&1 || { echo "claude-guard needs Node.js 18 or newer." >&2; exit 1; }

mkdir -p "$BASE/hooks"
HERE="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
if [ -f "$HERE/guard.mjs" ] && grep -q "claude-guard" "$HERE/guard.mjs"; then
  cp "$HERE/guard.mjs" "$BASE/hooks/guard.mjs"
else
  curl -fsSL "$RAW" -o "$BASE/hooks/guard.mjs"
fi

# Add the hook to settings.json without disturbing anything already there.
GUARD_PATH="$BASE/hooks/guard.mjs" SETTINGS="$BASE/settings.json" node -e '
const fs = require("fs");
const file = process.env.SETTINGS;
const command = `node "${process.env.GUARD_PATH}"`;
let settings = {};
if (fs.existsSync(file)) {
  try { settings = JSON.parse(fs.readFileSync(file, "utf8")); }
  catch { console.error(`${file} is not valid JSON. Fix it and run the installer again.`); process.exit(1); }
  fs.copyFileSync(file, file + ".backup");
}
settings.hooks ??= {};
settings.hooks.PreToolUse ??= [];
const already = settings.hooks.PreToolUse.some((g) => (g.hooks || []).some((h) => String(h.command || "").includes("guard.mjs")));
if (!already) {
  settings.hooks.PreToolUse.push({
    matcher: "Bash|Read|Write|Edit|MultiEdit|NotebookEdit",
    hooks: [{ type: "command", command }],
  });
}
fs.writeFileSync(file, JSON.stringify(settings, null, 2) + "\n");
console.log(already ? "claude-guard was already in " + file : "Added claude-guard to " + file);
'

echo "Done. Start a new Claude Code session to switch it on."
