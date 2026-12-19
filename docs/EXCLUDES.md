# Exclude/include rules (Phase 9)

Backups include everything under the source directory except what
these rules exclude. Nothing is excluded by default: presets are
opt-in, so a backup never silently drops files you did not ask to
drop. Every `backup` run reports how many paths were excluded.

## Where rules come from (lowest precedence first)

1. **Profile presets** — only when enabled (`exclude_presets = true`
   in config, `init --exclude-presets`, or `backup --presets`;
   `backup --no-presets` overrides config for one run).
2. **Config** `exclude = [...]`, then `include = [...]`.
3. **`.tbignore` files** — in the source root and any subdirectory;
   deeper files override shallower ones, and a subdirectory's rules
   apply only beneath that directory.
4. **CLI** `backup --exclude <glob>` / `--include <glob>`
   (repeatable) — highest precedence.

The last matching rule wins. `include` patterns are negations:
they re-include paths an earlier rule excluded.

## Pattern syntax (gitignore-like subset)

```gitignore
# comment
*.log                 # any *.log, at any depth
!important.log        # ...except this one, anywhere
build/                # directories named build, at any depth
/build                # only the build directory at the source root
docs/generated/       # anchored: this exact directory
src/*.o               # anchored; * does not cross /
**/*.tmp              # ** crosses directories (also matches at root)
file?.txt             # ? = one character (not /)
[abc]x  [!a-z]y       # character classes and ranges
node_modules          # a directory name excludes its whole tree
```

- A pattern with no `/` (other than a trailing one) matches the
  file or directory **name at any depth**.
- A pattern containing a `/`, or starting with `/`, is **anchored**
  to the directory the rule belongs to (source root for config/CLI
  rules, the `.tbignore` file's directory for `.tbignore` rules).
- A trailing `/` matches directories only — but everything under a
  matched directory is excluded with it.
- `!pattern` re-includes. Re-including a file inside an excluded
  directory works (`build/` + `!build/keep.txt`); the scan descends
  into excluded directories whenever any negation rule exists.
- `\#` and `\!` escape a literal leading `#` / `!`; `\` escapes
  glob characters.

The `.tbignore` file itself is backed up like any other file
(unless you exclude it), so your rules travel with the backup.

## Presets

Personal: `.DS_Store`, `Thumbs.db`, `desktop.ini`, `*.tmp`,
`*.temp`, `~$*` (Office lock files), `.cache/`, `node_modules/`,
`.git/`, `__pycache__/`, `*.pyc`.

Server: `*.pid`, `*.swp`, `*.swo`, `*~`, `core`, `core.*`,
`.cache/`, `node_modules/`, `.git/`, `__pycache__/`, `*.pyc`,
`*.tmp`.

Logs are deliberately **not** in the server preset — on a server
they are often the point of the backup. Add `exclude = ["*.log"]`
yourself if you disagree for a particular source.

## Symlinks and special files

Symlinks are skipped (and counted in the backup report) unless
`follow_symlinks = true`. When following, directory cycles are
detected and the looping link is skipped. Sockets, fifos and
devices are always skipped and counted. Empty directories are not
recorded in snapshots (restore recreates only directories that
contain files).

## Config

```toml
exclude = ["*.log", "build/"]
include = ["important.log"]
exclude_presets = false
```

Env overrides: `TB_BACKUP_EXCLUDE` / `TB_BACKUP_INCLUDE`
(OS path-list separated patterns), `TB_BACKUP_EXCLUDE_PRESETS`.
