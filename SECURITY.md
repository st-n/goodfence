# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.4.x` | Yes |
| `0.3.x` | Security fixes only |

## Trust Boundaries & Threat Model

`goodfence` explicitly separates **hard CI enforcement** from **local same-UID guardrails**:

1. **Hard Security Boundary — CI Target-Tip Policy Authority (`goodfence check --ci --target <ref>`):**
   - Policy files (`.goodfence/{config,baseline,variants,waivers}.toml`) are read from the protected target branch tip `T`, never trusted from the PR working tree.
   - Code is evaluated on the prospective merge tree `P` (`git merge-tree --write-tree T HEAD`) directly from git blobs without checking out working files or executing git filters.
   - Case-folding `.goodfence` aliases (e.g., `.Goodfence/`), symlinked policy files (`120000`), and mixed code + policy-loosening PRs (`goodfence-policy-mixed`) all hard-fail.
   - **Required companion controls:** Protect the target branch with required CI checks and `.github/CODEOWNERS` over `.goodfence/`, `.github/CODEOWNERS`, `.github/workflows/`, `scripts/verify_export.py`, and `export/INVENTORY.txt` so a PR cannot disable CI or tamper with the verifier.

2. **Same-UID Local Guardrails (`goodfence hook stop`, `--mode local`, per-worktree pins):**
   - The Stop hook and per-worktree SHA-256 + mode pins (`goodfence policy accept`) catch accidental regressions and silent agent policy edits during local coding sessions.
   - They are **not** a security boundary against a determined same-UID process that already holds write access to local `.git/` files; protected CI remains the hard authority.

3. **Blind Review & Provider Threat Model (`goodfence review`):**
   - **Host vs. sandbox boundary:** Inside offline or `--unshare-net` agent sandboxes, use `goodfence review --dry-run` to seal `goodfence-pack/2`, run `secrets/2`, verify budget completeness (`omitted[]`), and compute the deterministic pack SHA-256 without transmitting any data. Live `--with` review against hosted or networked providers requires network access and is intended for the host or CI environment with controlled credentials (inside `--unshare-net`, hosted/networked providers fail closed with exit `3` as `network-blocked` or `client-not-found`, while local `custom` reviewers can still execute offline).
   - **Provider config custody:** `~/.config/goodfence/providers.toml` (`schema = 2`) and optional `~/.config/goodfence/review-allowlist.txt` are opened exclusively via `os.open(O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)` + `os.fstat` verifying regular file, caller UID, `0600`/`0400` permissions (no execute, group, or other bits), and a caller-owned non-group/world-writable parent directory. Nothing is read from repository `.goodfence/` for reviews. Literal keys in `providers.toml` (including decoded `model`, `argv`, and `base_url` strings) are rejected by `secrets/2` (exit `2`).
   - **Secret & env-leak choke point:** Every pack file, raw path, prompt, HTTP request body, and provider report passes unchunked whole-buffer `secrets/2` scanning (hard 8 MiB refusal ceiling, zero override flag) plus `check_no_env_leak` (refusing any report containing a configured env value `>= 8` bytes). Provider stderr and non-200 HTTP error bodies are never retained.
   - **Honest client isolation accounting:** `review-receipt.json` explicitly records provider isolation: `"client"` for `claude` (`--restricted --tools "Read,Grep,Glob" --strict-mcp-config --permission-prompts none --no-session-persistence`), `"none"` for `codex` (`codex exec -s read-only`), `gemini` (`--approval-mode=plan`, with `GEMINI_CLI_TRUST_WORKSPACE=true` for its freshly materialized `0700` pack directory), and `custom` (operator-defined `argv` strictly from `0600 ~/.config/goodfence/providers.toml`, `shell=False`, fixed `argv[0]`, single-pass `{model}` / `{pack_dir}` / `{out_file}` placeholders only — none restrict arbitrary same-UID reads), and `"api"` for `openai-compat` (no local filesystem tools; isolated `python -P -m goodfence.review.http_child` child using pure `http.client` with no redirects, no proxies, default TLS context, post-connect peer IP recheck, and `SIGKILL` process-group deadline).
   - **Prompt injection defense-in-depth:** Source blobs, diffs, comments, and filenames are untrusted input. `goodfence review` frames all pack data as untrusted data (with derived per-pack framing nonces for HTTP requests), validates strict `goodfence-review/1` citations and `CHECKED` coverage, and enforces blind concurrent dispatch (separate `0700` pack copies; artifacts publish to an `--out` directory verified strictly outside toplevel, worktree gitdir, and common gitdir only after all providers complete). Prompt injection against a single model cannot be eliminated by formatting alone; run multiple independent vendors blindly for high-stakes changes.

4. **Subprocess & Filesystem Safety Invariants:**
   - **Safe launch:** Agent hooks and `review/http_child` spawn `[sys.executable, "-P", "-m", ...]` in an empty temporary working directory with all `PYTHON*` environment variables removed (preserving only `PYTHONDONTWRITEBYTECODE`), preventing untrusted repositories from shadowing `goodfence` or Python stdlib modules via `sys.path[0]` or child `PYTHONPATH`. When the parent hook itself may be invoked with a hostile `PYTHONPATH`, run `<abs-python> -I -m goodfence hook stop`.
   - **Symlink-safe repo & CLI output writes:** Writes inside repositories and git admin directories traverse every component with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`; `goodfence check --output` writes atomically via temp file + `os.replace` while refusing leaf symlinks, directories, and special files. Git hooks are published atomically via temp file + `os.fsync` + exclusive `os.link` and only when `toplevel/.git` is a real directory owned by `getuid()`. Linked-worktree `.git` gitfiles are trusted only when `<git-dir>/gitdir` points back to that exact worktree, keeping all writes strictly inside that worktree's own `git_dir` (never mutating shared hooks or primary `info/exclude`).
   - **Home config writes:** Client config paths (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.config/goodfence`) follow symlinks only when both link and target belong to `getuid()`, write the resolved target file (never clobbering symlinks), preserve file modes, and hold an exclusive `flock` across read-modify-write updates.
   - **Export verification:** `scripts/verify_export.py` (`<= 300` LOC) runs under `python3 -I -S` with zero third-party or package imports, defaulting to `export/INVENTORY.txt`, always enforcing its built-in secret/path denylist (+ optional `--denylist`) over both raw archive/container bytes and unpacked members, validating single sdist roots and wheel `.dist-info` filename binding, regular ZIP/TAR modes (including zero-payload ZIP dir entries), RFC-822 `Requires-Dist` headers, strict UTF-8/BOM decoding, and a single 32 MiB streaming byte budget.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories at:

`https://github.com/st-n/goodfence/security/advisories`

Include a minimal reproducer (commands, inputs, expected vs. actual behavior) and the affected version. Do not open public issues for unpatched vulnerabilities.
