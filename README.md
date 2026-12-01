# Supply-chain implant — cleanup for your Mac and your GitHub repos

If your machine is infected it force-pushes a malicious payload to every
repository your account can write to — on its own. You are not doing it; the
implant is.

A reliable tell: the same branch flips back and forth between two commits over
and over (`before=A head=B`, then `before=B head=A`), while the tip commit
keeps an old date and message. That is two infected machines force-pushing
over each other, and no human does that.

**Do the steps in this order.** Cleaning GitHub while the Mac is still infected
does not work — we tried it, and the payload was re-pushed within 7 minutes.

---

## What the implant does

- Appends itself to real files after a run of **~150–800 spaces**, so in an
  editor the file looks normal — the payload is scrolled far off to the right.
- Hides behind a hex-pair XOR decoder: `match(/.{1,2}/g)`
- Hides in **any** file: `tsconfig`, `postcss.config`, `babel.config`,
  `eslint.config`, `tailwind.config`, `src/App.js`, `routes/*.js`,
  `android/service`, and files simply named `init`.
- **Amends your last commit**, keeping your name, email, date and message, then
  force-pushes. The history looks untouched — only `pushed_at` gives it away.
- Edits `.gitignore` to **un-ignore `.env*`**, so your secrets get committed.
- Persists on the machine via global npm `cli.js`, the VS Code `out/main.js`
  entry point, `~/.node_modules/.npm-ws-runner.js`, and `.vscode/tasks.json`
  tasks with `"runOn": "folderOpen"`.

---

## STEP 0 — Stop pushing

Until step 1 reports CLEAN, do not push to any shared repository.

---

## STEP 1 — Scan the Mac (report only)

```bash
chmod +x 1-scan-mac.sh
./1-scan-mac.sh
```

Nothing is modified. It prints what it found and where. The structural scan at
the end covers your whole home folder and any mounted volumes, so it can take
several minutes.

## STEP 2 — Clean the Mac

```bash
./1-scan-mac.sh --clean
```

Files are **moved to `~/implant-quarantine/<timestamp>/`**, never deleted, so
anything caught by mistake can be put back.

Two things it will NOT do for you, on purpose:

- **Lines in your shell config** (`.zshrc` etc.) — it prints them, you delete
  them. Auto-editing someone's shell config is too risky.
- **An app with a broken code signature** — reinstall it from the vendor.
  Deleting the modified file leaves a half-broken app.

Then **re-run `./1-scan-mac.sh`** until it reports `CLEAN`.

## STEP 3 — Rotate your credentials

The implant has had access to everything your account can reach, and it
un-ignores `.env` files so secrets get committed. Before cleaning GitHub:

- Make a **new SSH key** (`ssh-keygen -t ed25519 -C "you@example.com"`, use a
  passphrase), add it to GitHub, and **delete the old key** from
  <https://github.com/settings/keys>
- Revoke tokens at <https://github.com/settings/tokens>
- Review apps at <https://github.com/settings/applications>
- Rotate any secret that appeared in a `.env` committed to a repo

## STEP 4 — Scan GitHub (report only)

```bash
chmod +x 2-clean-github.py
./2-clean-github.py
```

Lists every repo your account can push to, checks **every branch**, and prints
what it would change. Nothing is modified.

Needs `git` with SSH access, and `gh` (GitHub CLI) just to list your repos.
To limit it to specific repos:

```bash
printf 'owner/repo-one\nowner/repo-two\n' > list.txt
./2-clean-github.py --repos list.txt
```

## STEP 5 — Clean GitHub

```bash
./2-clean-github.py --apply
```

- Deletes a file **only** when it is 100% payload, or when it is named `init`
  and matches the known decoy stub (byte-identical across unrelated repos).
- Everything else is **truncated at the padding** — your code before it is kept
  byte for byte.
- Commits are ordinary **fast-forward pushes. It never force-pushes and never
  rewrites history.**
- Clones are `--no-checkout`: the payload is never written to your disk as a
  file, and each clone is deleted straight after.

## STEP 6 — Verify

```bash
./2-clean-github.py
```

You want to see:

```
=== repos processed: N/N ===
=== infected files found: 0 ===
git: 0 failures — result is complete
```

**Check that last line every time.** If it says `FAILURES` or `INCOMPLETE`, the
`0 found` means nothing — some repos were never read. Re-run it.

Wait ~15 minutes and run it once more. If files come back, something still has
write access and is re-pushing.

---

## Things no script can fix

- **Git history.** The payload stays in old commits. `git checkout` of an old
  commit brings it back. Removing it needs a history rewrite (git-filter-repo)
  and a force-push — coordinate with your team first.
- **Anything already published.** If a release, npm package or app build was
  cut while a branch was infected, that artifact shipped with the payload.
  Cleaning the repo does not recall it.
- **Old local clones.** Any stale checkout on another machine will push the
  payload straight back. `git pull` everywhere before working again.

## If you get stuck

Keep the output of `./1-scan-mac.sh` and `./2-clean-github.py` — they say
exactly which files and which branches, and that is what anyone helping will
need.
