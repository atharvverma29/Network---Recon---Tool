# Project Agent Guidelines

## GitHub Workflow

Follow this workflow automatically after completing every logical feature or development milestone—do not wait for manual commit requests:

1. **Review changed files** (`git status`) to verify all modified, added, and untracked files.
2. **Run relevant tests** and fix any failures before committing.
3. **Inspect the diff** (`git diff` and `git diff --staged`) for unintended changes, debug leftovers, or sensitive data.
4. **Stage relevant files** explicitly (`git add <files>`), avoiding unrelated or temporary files.
5. **Create a meaningful Conventional Commit**, for example:
   - `feat: add Nmap scanner integration`
   - `feat: implement XML parsing`
   - `feat: add service identification`
   - `test: add unit tests`
   - `docs: update README`
6. **Push the commit** to `origin/main` (`git push origin main`).
7. **Verify the push** succeeded (confirm exit status, branch tracking, and `git status`).

## Security & Repository Hygiene Rules

- **Never** commit passwords, API tokens, SSH keys, `.env` secrets, or credentials.
- **Never** commit virtual environments (e.g., `.venv/`, `venv/`, `env/`).
- **Never** force push (`--force`, `--force-with-lease`, `-f`).
- **Never** overwrite or rewrite existing commit history (no `git reset --hard`, `git rebase` on pushed commits, or `git commit --amend` on pushed commits).
- **Never** commit unrelated or temporary files (caches, logs, build artifacts, OS junk).
- **On Git errors:** Stop and clearly explain the exact Git error and how to resolve it.
