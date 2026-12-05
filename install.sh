#!/usr/bin/env sh
# Install claude-guard as a Claude Code hook.
#   ./install.sh            for your user   (~/.claude)
#   ./install.sh --project  for this repo   (./.claude)
#   add --strict to block tool calls if the guard itself fails or times out
#   (needs Claude Code 2.1.295 or newer; without it a broken guard asks nothing and blocks nothing)
set -eu

RAW="https://raw.githubusercontent.com/velutinous/claude-guard/main/guard.mjs"
BASE="$HOME/.claude"
STRICT=0
for arg in "$@"; do
  case "$arg" in
    --project) BASE="$(pwd)/.claude" ;;
    --strict) STRICT=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 1 ;;
  esac
done

command -v node >/dev/null 2>&1 || { echo "claude-guard needs Node.js 18 or newer." >&2; exit 1; }

mkdir -p "$BASE/hooks"
HERE="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
if [ -f "$HERE/guard.mjs" ] && grep -q "claude-guard" "$HERE/guard.mjs"; then
  cp "$HERE/guard.mjs" "$BASE/hooks/guard.mjs"
else
  curl -fsSL "$RAW" -o "$BASE/hooks/guard.mjs"
fi

# Add the hook to settings.json without disturbing anything already there.
GUARD_PATH="$BASE/hooks/guard.mjs" SETTINGS="$BASE/settings.json" STRICT="$STRICT" node -e '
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
const MATCHER = "Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit";
const strict = process.env.STRICT === "1";
const isGuard = (h) => String(h.command || "").includes("guard.mjs");
const group = settings.hooks.PreToolUse.find((g) => (g.hooks || []).some(isGuard));
if (group) {
  // An earlier install: bring its list of tools up to date, and leave everything else as it is.
  const tools = new Set(String(group.matcher || "").split("|").filter(Boolean));
  for (const tool of MATCHER.split("|")) tools.add(tool);
  group.matcher = [...tools].join("|");
  if (strict) for (const h of group.hooks.filter(isGuard)) h.onFailure = "block";
} else {
  settings.hooks.PreToolUse.push({
    matcher: MATCHER,
    hooks: [{ type: "command", command, ...(strict ? { onFailure: "block" } : {}) }],
  });
}
fs.writeFileSync(file, JSON.stringify(settings, null, 2) + "\n");
console.log(group ? "Updated claude-guard in " + file : "Added claude-guard to " + file);
if (strict) console.log("Strict mode: if the guard fails or times out, the tool call is blocked.");
'

echo "Done. Start a new Claude Code session to switch it on."
