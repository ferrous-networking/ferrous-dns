---
name: dependabot-round-checks
description: What CI does not cover when merging a batch of Dependabot PRs — the source Dockerfile is never built, docs bumps pass Build MkDocs regardless, adjacent requirements.txt bumps conflict, a release that misses the docs/changelog.md row turns every PR red, and a cargo bump can deprecate a test API or land a yanked version
type: project
---

Learned while merging #396–#400 on 2026-11-22, and #420–#421 on 2026-11-30.

- **Every PR red on "Docs Consistency" only, right after a release:** the release PR shipped without the new series row in `docs/changelog.md`. v1.0.0 (#395, `810728c0`, 2026-11-16) did; its checklist item asks for it. `main` itself is red too. The row went in as a separate `docs(changelog)` commit on #398 (`86a17c19`).
- **The source `Dockerfile` is never built in CI.** `docker.yml` builds only `Dockerfile.release`, and the CI Build job compiles the gnu target on stable. So a `rust:X-alpine` bump needs a local `docker build`. To stay at half the cores, build a scratch copy with `ENV CARGO_BUILD_JOBS=<half>` inserted after `FROM`. Then start a prefixed container ([[live-test-container-names]] style) and wait for `healthy`. #400 (rust 1.100) built in ~5 min at 8 jobs.
- **Docs bumps:** Build MkDocs passing says little. Build the site twice in Python 3.12 venvs (CI's version), once per requirements set, and diff the HTML after normalizing the material `bundle.<hash>.min.js` name. That also proves `pymdownx.snippets` still pulls `CHANGELOG.md` into the changelog page.
- **Two pip PRs touching adjacent lines of `requirements.txt` conflict** once the first merges. Merging `origin/main` into the bot branch and pushing (no force push) resolved it.
- **Two Cargo.lock PRs:** before merging the second, a no-commit merge plus `cargo metadata --locked` confirms the combined lock resolves.
- **PR checks are frozen at their run date.** RUSTSEC-2026-0592 (`url` 2.5.8, published 2026-11-20) turned `main`'s Security Audit red right after five PRs that were green on 11-16. Watch `main`'s audit job after a round. The fix was PR #405 (`url` 2.5.9).
- **A cargo bump can deprecate an API the tests use (2026-11-30, #420).** hickory-proto 0.26.4 deprecated `TXT::new` and `NSEC3::new`. Clippy stops at the first target that fails, so each run shows one more; list them all instead: grep `#[deprecated(since` in the new crate's source under `~/.cargo/registry/src/*/`, then grep the workspace for those names. Replacements: `TXT::try_from(String)` for one string, `TXT::try_new` over an iterator of `Vec<u8>` for several, `NSEC3::try_new` with the same arguments; all return a `Result`. There is no `From<&str>` or `From<String>` for `Box<[u8]>`, so `&str` items do not compile.
- **A green Security Audit says nothing about yanked versions.** `cargo audit` reports `yanked` among the "allowed warnings" and exits 0. #420 carried sha2 0.11.2, yanked five days after its release; 0.11.3 came out the day the PR was opened. Read the audit output for `yanked` on every version the PR adds, and check `/api/v1/crates/<name>/versions` on crates.io for the successor. The fix was `cargo update -p sha2@0.11.2 --precise 0.11.3`; the `@version` is needed when two majors are in the lock.
- **Editing a Dependabot lock with cargo adds lines of its own.** After that update cargo also listed `getrandom 0.3.4` under ahash 0.8.15, whose range is `>=0.3.1, <0.5`. Dependabot's lock passes `cargo metadata --locked` either way, so the extra line is cargo's normalization, not a conflict to chase.

**How to apply:** before merging a Dependabot batch, compare each PR's failures with `main`'s own CI run, then run the checks above for whatever CI does not build.
