<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:7F5AF0,100:2CB67D&height=180&section=header&text=claude-guard%20%F0%9F%9B%A1%EF%B8%8F&fontSize=48&fontColor=ffffff&fontAlignY=38" alt="claude-guard" width="100%" />
</p>

<p align="center">
  <b>A safety net for Claude Code.</b><br>
  Blocks destructive commands, keeps your secrets out of the conversation, and stops API keys landing in your code.<br>
  One file. Zero dependencies. Installs in ten seconds.
</p>

<p align="center">
  <a href="https://github.com/velutinous/claude-guard/actions/workflows/test.yml"><img src="https://github.com/velutinous/claude-guard/actions/workflows/test.yml/badge.svg" alt="Tests" /></a>
  <img src="https://img.shields.io/badge/dependencies-0-2CB67D" alt="Zero dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-7F5AF0" alt="MIT license" />
  <a href="https://github.com/velutinous/claude-guard/stargazers"><img src="https://img.shields.io/github/stars/velutinous/claude-guard?color=7F5AF0" alt="Stars" /></a>
</p>

---

## Why

Claude Code is fast, and it runs real commands on your real machine. Almost always that's what you want. Now and then it isn't: a cleanup that runs `rm -rf` one folder too high, a "quick look" at `.env` that puts your production keys into the conversation, a force-push to `main`, or a token pasted straight into a config file and committed.

`claude-guard` is a [hook](https://code.claude.com/docs/en/hooks) that checks every command, file read and file write before it happens. Normal work passes through untouched. The handful of things you'd regret are stopped, and Claude is told why so it can pick a safer route. For example:

```
> clean up the build folders

● Bash(rm -rf ~)
  ⎿ Denied by hook: claude-guard [rm-home]: Refusing to recursively delete your home folder.

● I shouldn't delete the home folder. I'll remove only ./dist and ./build instead.
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/velutinous/claude-guard/main/install.sh | sh
```

That copies `guard.mjs` into `~/.claude/hooks/` and adds one entry to `~/.claude/settings.json`. Your existing settings are kept, and a backup is saved next to the file. You need Node.js 18 or newer.

To protect a single project and share the setup with your team through the repo:

```bash
git clone https://github.com/velutinous/claude-guard
cd your-project
../claude-guard/install.sh --project
```

<details>
<summary>Install by hand</summary>

Save [`guard.mjs`](guard.mjs) to `~/.claude/hooks/guard.mjs`, then add this to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [{ "type": "command", "command": "node \"$HOME/.claude/hooks/guard.mjs\"" }]
      }
    ]
  }
}
```

</details>

### Strict mode

By default Claude Code lets a tool call go ahead if a hook crashes or times out. The guard catches its own errors and asks you, but it cannot catch Node.js being missing or the file being deleted. On Claude Code 2.1.295 or newer you can close that gap:

```bash
./install.sh --strict
```

This adds `"onFailure": "block"` to the hook, so a guard that cannot run blocks the call. The trade-off is real: if the guard file goes missing, every shell and file call is blocked until you fix or remove the hook. Running the installer again also updates an older install to cover the PowerShell tool.

## What it does

Each rule either **blocks** the action outright or makes Claude Code **ask you first**, even if you've turned on auto-approve.

| Rule | Action | Catches |
|---|---|---|
| `rm-root`, `rm-home` | Block | `rm -rf /`, `rm -rf ~`, `rm -rf $HOME`, system folders, and `find / -delete` |
| `rm-everything` | Ask | `rm -rf .`, `rm -rf *`, `rm -rf ..` |
| `disk-wipe` | Block | `mkfs`, `dd of=/dev/sda`, `shred`, writing to raw disks |
| `fork-bomb` | Block | `:(){ :\|:& };:` |
| `perms-root` | Block | `chmod -R` or `chown -R` on `/` or your home folder |
| `read-secret` | Block | Reading `.env`, SSH private keys, `.pem` files, cloud credentials, `.npmrc`, with the Read tool or with `cat`, `grep`, `cp` and friends |
| `upload-secret` | Block | `curl -d @.env`, `env \| curl` |
| `commit-secret` | Block | `git add .env` |
| `write-secret` | Block | Writing a real-looking AWS, GitHub, Anthropic, OpenAI, Stripe, Slack or Google key, or a private key, into a file |
| `edit-secret-file` | Ask | Editing `.env` and other secrets files |
| `force-push-main` | Block | Force-pushing `main`, `master`, `production` or `release` |
| `force-push` | Ask | Force-pushing any other branch |
| `git-reset-hard`, `git-clean` | Ask | Commands that throw away uncommitted work |
| `skip-hooks` | Ask | `--no-verify` |
| `pipe-to-shell` | Ask | `curl ... \| sh` |
| `sql-drop` | Ask | `DROP TABLE`, `DROP DATABASE`, `TRUNCATE TABLE` |
| `publish`, `power` | Ask | `npm publish`, `shutdown`, `reboot` |
| `guard-config` | Ask | Anything that would change or remove the guard itself: its rule file, the hook script, Claude Code's `settings.json`, or the whole `.claude` folder |
| `guard-error` | Ask | The guard could not check a call. It hands the decision to you instead of waving the call through. |

**On Windows too.** Claude Code has a separate PowerShell tool, and the same protections apply there: `Remove-Item -Recurse C:\`, `rd /s`, `Format-Volume`, `Get-Content .env`, `irm ... | iex` and the rest are caught in their PowerShell spellings.

**It protects itself.** A project can switch rules off in `.claude/guard.json`, so an assistant could otherwise write that file and disarm the guard. Any change to the guard's own files asks you first.

It understands quoting, so `echo "never run rm -rf /"` and `grep "cat .env" docs` pass. It looks inside `bash -c "..."`, `eval`, `sudo`, `xargs` and `$(...)`. Safe look-alikes such as `.env.example` and `id_ed25519.pub` are left alone.

## Turn a rule off

Create `.claude/guard.json` in a project and list the rule ids you don't want there:

```json
{ "allow": ["git-reset-hard", "publish"] }
```

## What it is not

This is a seatbelt, and it is honest about that. It matches known dangerous patterns, so a determined or unlucky command can get past it: a script that deletes files from inside Python, an obfuscated string, a tool it has never heard of. It does not replace a sandbox, backups, branch protection, or reading what you approve. Use it as one layer, alongside Claude Code's own permission settings.

## Development

```bash
npm test
```

The tests cover more than 140 commands and file paths, on both Unix shells and PowerShell, including the ones that must keep working. If you find a dangerous command that gets through, or a normal one that gets blocked, please [open an issue](https://github.com/velutinous/claude-guard/issues) with the exact command.

## License

[MIT](LICENSE). This is an unofficial community project and is not affiliated with or endorsed by Anthropic. If it saved you from a bad day, a ⭐ helps other people find it.
