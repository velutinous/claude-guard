#!/usr/bin/env node
/**
 * claude-guard: a safety net for Claude Code.
 * https://github.com/velutinous/claude-guard
 *
 * A PreToolUse hook that blocks destructive shell commands, keeps secret files
 * from being read, and stops credentials from being written into your code.
 * One file, zero dependencies. MIT License.
 */

import { readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";

// ---------------------------------------------------------------- helpers ---

const HOME_FORMS = new Set(["~", "~/", "~/*", "$HOME", "$HOME/", "$HOME/*", "${HOME}", "${HOME}/", "${HOME}/*"]);
const ROOT_FORMS = new Set(["/", "/*", "/.", "/.."]);
const SYSTEM_DIRS = /^\/(bin|boot|dev|etc|home|lib|lib64|opt|root|sbin|sys|usr|var|Users|System|Library|Applications)\/?\*?$/;
const HERE_FORMS = new Set([".", "./", "./*", "*", "..", "../", "../*", ".*"]);


/**
 * Split a shell command line into simple commands, each a list of words.
 * Quote-aware, so text inside quotes is never mistaken for a command.
 * Good enough for a safety net. It is not a full shell parser.
 */
export function parse(command) {
  const src = String(command ?? "");
  const commands = [];
  let words = [];
  let word = "";
  let started = false;
  let quote = null;
  const endWord = () => {
    if (started) words.push(word);
    word = "";
    started = false;
  };
  const endCommand = () => {
    endWord();
    if (words.length) commands.push(words);
    words = [];
  };
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quote) {
      if (c === quote) quote = null;
      else if (c === "\\" && quote === '"' && i + 1 < src.length) word += src[++i];
      else word += c;
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      started = true;
    } else if (c === "\\" && i + 1 < src.length) {
      word += src[++i];
      started = true;
    } else if (/\s/.test(c)) {
      if (c === "\n") endCommand();
      else endWord();
    } else if (";|&(){}`".includes(c)) {
      endCommand();
    } else if (c === "$" && src[i + 1] === "(") {
      endCommand();
      i++;
    } else {
      word += c;
      started = true;
    }
  }
  endCommand();
  return commands;
}

const WRAPPERS = /^(sudo|doas|command|exec|nohup|time|env|nice|xargs)$/;

function stripWrappers(words) {
  let w = words;
  while (w.length && (WRAPPERS.test(w[0]) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0]))) w = w.slice(1);
  return w;
}

const SECRET_FILE_PATTERNS = [
  /(^|\/)\.env(\.(?!example$|sample$|template$|dist$|defaults$)[\w.-]+)?$/i,
  /(^|\/)\.dev\.vars$/i,
  /(^|\/)id_(rsa|dsa|ecdsa|ed25519)$/i,
  /\.(pem|p12|pfx|key|keystore|jks)$/i,
  /(^|\/)\.aws\/credentials$/i,
  /(^|\/)\.ssh\/(?!.*\.pub$|known_hosts$|config$|authorized_keys$)[^/]+$/i,
  /(^|\/)\.netrc$/i,
  /(^|\/)\.npmrc$/i,
  /(^|\/)\.pypirc$/i,
  /(^|\/)\.docker\/config\.json$/i,
  /(^|\/)\.kube\/config$/i,
  /(^|\/)(credentials|secrets?)\.(json|ya?ml|toml)$/i,
  /(^|\/)service[-_]?account[\w.-]*\.json$/i,
];

export function isSecretFile(path) {
  const p = String(path || "").replace(/^["']|["']$/g, "").replace(/\\/g, "/");
  return SECRET_FILE_PATTERNS.some((re) => re.test(p));
}

const SECRET_VALUE_PATTERNS = [
  ["AWS access key", /\b(AKIA|ASIA)[0-9A-Z]{16}\b/],
  ["GitHub token", /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/],
  ["GitHub fine-grained token", /\bgithub_pat_[A-Za-z0-9_]{60,}\b/],
  ["Anthropic API key", /\bsk-ant-[A-Za-z0-9_-]{24,}\b/],
  ["OpenAI API key", /\bsk-(proj-)?[A-Za-z0-9_-]{40,}\b/],
  ["Stripe live key", /\b(sk|rk)_live_[A-Za-z0-9]{20,}\b/],
  ["Slack token", /\bxox[abprs]-[A-Za-z0-9-]{20,}\b/],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["private key", /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/],
];

export function findSecret(text) {
  const s = String(text || "");
  for (const [label, re] of SECRET_VALUE_PATTERNS) if (re.test(s)) return label;
  return null;
}

// ------------------------------------------------------------------ rules ---

const deny = (id, reason) => ({ decision: "deny", id, reason });
const ask = (id, reason) => ({ decision: "ask", id, reason });

function checkRm(w) {
  if (w[0] !== "rm") return null;
  const flags = w.filter((x) => x.startsWith("-")).join(" ");
  const recursive = /(^|\s)-[a-zA-Z]*[rR]|--recursive/.test(flags);
  if (!recursive) return null;
  const targets = w.slice(1).filter((x) => !x.startsWith("-"));
  for (const t of targets) {
    if (ROOT_FORMS.has(t) || SYSTEM_DIRS.test(t)) return deny("rm-root", `Refusing to recursively delete "${t}".`);
    if (HOME_FORMS.has(t)) return deny("rm-home", "Refusing to recursively delete your home folder.");
  }
  for (const t of targets) {
    if (HERE_FORMS.has(t)) return ask("rm-everything", `"rm -r ${t}" deletes everything in the current folder.`);
  }
  return null;
}

const READERS = /^(cat|less|more|head|tail|bat|nl|tac|xxd|od|strings|base64|grep|rg|awk|sed|cut|sort|source|\.|cp|scp|rsync|open|code|vim?|nano)$/;

function checkWords(words, depth) {
  const w = stripWrappers(words);
  if (!w.length) return null;
  const cmd = w[0];
  const line = w.join(" ");

  const rm = checkRm(w);
  if (rm) return rm;

  if (/^mkfs(\.|$)/.test(cmd) || cmd === "wipefs" || cmd === "shred") return deny("disk-wipe", `"${cmd}" destroys data on a disk.`);
  if (cmd === "dd" && /\bof=\/dev\/(sd|hd|nvme|disk|vd|mmcblk)/.test(line)) return deny("disk-wipe", "Refusing to write raw data over a disk.");
  if (w.some((t, i) => /^\/dev\/(sd|hd|nvme|disk|vd|mmcblk)/.test(t) && /^\d*>>?$/.test(w[i - 1] || ""))) return deny("disk-wipe", "Refusing to write raw data over a disk.");
  if (w.some((t) => /^\d*>>?\/dev\/(sd|hd|nvme|disk|vd|mmcblk)/.test(t))) return deny("disk-wipe", "Refusing to write raw data over a disk.");

  // A shell given a command string: check that string too.
  if (/^(ba|z|da|k)?sh$|^eval$/.test(cmd) && depth < 3) {
    const i = cmd === "eval" ? 0 : w.findIndex((t) => /^-[a-z]*c$/.test(t));
    if (i >= 0 && w[i + 1]) {
      const inner = checkBash(cmd === "eval" ? w.slice(1).join(" ") : w[i + 1], depth + 1);
      if (inner) return inner;
    }
  }
  if (/^(chmod|chown)$/.test(cmd) && /(^|\s)-[a-zA-Z]*R/.test(line) && w.slice(1).some((t) => ROOT_FORMS.has(t) || HOME_FORMS.has(t))) {
    return deny("perms-root", `Refusing to recursively change permissions on "${w[w.length - 1]}".`);
  }

  if (READERS.test(cmd)) {
    let args = w.slice(1).filter((t) => !t.startsWith("-"));
    if (/^(grep|rg|awk|sed)$/.test(cmd)) args = args.slice(1); // the first argument is a pattern, not a file
    const hit = args.find(isSecretFile);
    if (hit) return deny("read-secret", `"${hit}" looks like a secrets file, and its contents would enter the conversation.`);
  }
  if (/^(curl|wget|http|nc|ncat)$/.test(cmd)) {
    const hit = w.find((t) => /^@/.test(t) && isSecretFile(t.slice(1))) || w.find((t) => /=@/.test(t) && isSecretFile(t.split("=@")[1]));
    if (hit) return deny("upload-secret", "Refusing to upload a secrets file.");
  }

  if (cmd === "git") {
    const sub = w.slice(1).find((t) => !t.startsWith("-"));
    if (sub === "push" && /(^|\s)(--force|-f|--force-with-lease\S*|\+\S+)(\s|$)/.test(line)) {
      if (/\b(main|master|production|prod|release)\b/.test(line)) return deny("force-push-main", "Refusing to force-push a protected branch.");
      return ask("force-push", "Force-pushing rewrites history on the remote.");
    }
    if (sub === "reset" && /--hard/.test(line)) return ask("git-reset-hard", "git reset --hard discards uncommitted work.");
    if (sub === "clean" && /(^|\s)-[a-zA-Z]*f/.test(line)) return ask("git-clean", "git clean deletes untracked files for good.");
    if (/--no-verify/.test(line)) return ask("skip-hooks", "--no-verify skips this repository's safety checks.");
    if (sub === "add" && w.slice(2).some(isSecretFile)) return deny("commit-secret", "Refusing to stage a secrets file.");
  }

  if (/\b(drop\s+(database|schema|table)|truncate\s+table)\b/i.test(line)) return ask("sql-drop", "This SQL permanently deletes data.");
  if (/^(shutdown|reboot|halt|poweroff)$/.test(cmd)) return ask("power", `"${cmd}" would turn this machine off.`);
  if (cmd === "npm" && w[1] === "publish") return ask("publish", "This publishes a package publicly.");

  return null;
}

function checkBash(command, depth = 0) {
  const raw = String(command || "");
  if (/:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:[^}]*\}\s*;\s*:/.test(raw)) return deny("fork-bomb", "That is a fork bomb.");
  if (/\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/.test(raw)) {
    return ask("pipe-to-shell", "Piping a download straight into a shell runs code nobody has read.");
  }
  if (/\b(printenv|env|set)\b\s*\|\s*(curl|wget|nc|ncat)\b/.test(raw)) return deny("upload-secret", "Refusing to send environment variables over the network.");

  let pending = null;
  for (const words of parse(raw)) {
    const result = checkWords(words, depth);
    if (result?.decision === "deny") return result;
    if (result && !pending) pending = result;
  }
  return pending;
}

function checkRead(input) {
  const path = input.file_path || input.path || input.notebook_path;
  if (isSecretFile(path)) return deny("read-secret", `"${basename(String(path))}" looks like a secrets file, and its contents would enter the conversation.`);
  return null;
}

function checkWrite(input) {
  const text = [input.content, input.new_string, input.new_source, ...(input.edits || []).map((e) => e.new_string)].filter(Boolean).join("\n");
  const path = input.file_path || input.notebook_path || "";
  const label = findSecret(text);
  if (label && !isSecretFile(path)) return deny("write-secret", `This would write what looks like a real ${label} into ${basename(String(path)) || "a file"}. Use an environment variable instead.`);
  if (isSecretFile(path)) return ask("edit-secret-file", `"${basename(String(path))}" is a secrets file.`);
  return null;
}

/** Decide what to do with one tool call. Returns null to stay out of the way. */
export function evaluate(event, config = {}) {
  const input = event?.tool_input || {};
  let result = null;
  switch (event?.tool_name) {
    case "Bash":
      result = checkBash(input.command);
      break;
    case "Read":
      result = checkRead(input);
      break;
    case "Write":
    case "Edit":
    case "MultiEdit":
    case "NotebookEdit":
      result = checkWrite(input);
      break;
  }
  if (result && (config.allow || []).includes(result.id)) return null;
  return result;
}

export function loadConfig(cwd) {
  try {
    return JSON.parse(readFileSync(join(cwd || process.cwd(), ".claude", "guard.json"), "utf8"));
  } catch {
    return {};
  }
}

export function toHookOutput(result) {
  if (!result) return null;
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: result.decision,
      permissionDecisionReason: `claude-guard [${result.id}]: ${result.reason}`,
    },
  };
}

// -------------------------------------------------------------------- cli ---

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let raw = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => (raw += chunk));
  process.stdin.on("end", () => {
    let event;
    try {
      event = JSON.parse(raw);
    } catch {
      process.exit(0); // Not a hook call. Stay out of the way.
    }
    const output = toHookOutput(evaluate(event, loadConfig(event.cwd)));
    if (output) process.stdout.write(JSON.stringify(output));
    process.exit(0);
  });
}
