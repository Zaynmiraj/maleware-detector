#!/usr/bin/env python3
"""
2-clean-github.py — remove the supply-chain implant from GitHub repos.

RUN 1-scan-mac.sh FIRST. If the Mac is still infected it will re-push the
payload within minutes and this work is wasted.

SAFE BY DEFAULT: scans and reports. Nothing is changed without --apply.

    ./2-clean-github.py                     # scan every repo you can reach
    ./2-clean-github.py --apply             # scan + fix + push
    ./2-clean-github.py --repos list.txt    # limit to repos in a file

How it decides (structure, not filenames):
  a run of 150+ spaces hiding the payload off-screen, then an obfuscated
  hex-pair XOR decoder -- match(/.{1,2}/g)

What it does with a hit:
  * nothing before the padding        -> DELETE (the file IS the payload)
  * file named `init` matching the
    known decoy stub                  -> DELETE (dropper, not your code)
  * anything else                     -> truncate at the padding; everything
                                         before it is kept BYTE FOR BYTE
  * injected ESM->CJS shim at the top -> removed (attacker scaffolding)

Pushes are ordinary fast-forward commits. It NEVER force-pushes and never
rewrites history. Clones are --no-checkout: the payload is never written to
your disk as a file, and each clone is deleted immediately after.

Requires: git with SSH access to GitHub, and `gh` (GitHub CLI) only for
listing your repos -- not needed if you pass --repos.
"""
import utils.session
import argparse, json, os, re, shutil, subprocess, sys, tempfile
import concurrent.futures as cf

PAD  = re.compile(rb" {150,}")
DEC  = [b"match(/.{1,2}/g)", b"match'](/.{1,2}/g)"]
IOC  = re.compile(rb"var b[x]\s*=\s*'-?\d+'|A9-111[0]|__inzC[R]|M26063[0]A|eth_getBlockByNumbe[r]")
SKIP = re.compile(r"(^|/)(node_modules|dist|build|out|\.next|vendor|coverage|Pods|\.yarn)/")
CAND = re.compile(r"\.(js|cjs|mjs|ts|mts|cts|tsx|jsx|json|orc|vue|svelte|astro|config)$"
                  r"|(^|/)(init|api\.js|[^/.]+)$")
DECOY = [b"const ROOT = process.cwd();", b"state.ready = true;",
         b"module.exports = { init, state };", b"ensureDir(path.join("]
SHIM = re.compile(
    rb"^\s*import \{ createRequire \} from 'module';\s*\n+"
    rb"\s*var require = createRequire\(import\.meta\.url\);\s*\n"
    rb"\s*var module = \{ exports: \{\} \};\s*\n+", re.M)
MSG = "security: remove appended supply-chain payload"
ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
CLONES = None


def git(rd, *a, data=None, idx=None):
    try:
        e = dict(ENV)
        if idx:
            e["GIT_INDEX_FILE"] = idx
        r = subprocess.run(["git", *a], input=data, cwd=rd, capture_output=True,
                           timeout=1500, env=e)
        return r.returncode == 0, r.stdout, r.stderr.decode("utf8", "replace")
    except Exception as ex:
        return False, b"", f"git failed: {ex}"


def tainted(t):
    m = PAD.search(t)
    return bool(m and (any(s in t for s in DEC) or IOC.search(t[m.end():m.end()+3000])))


def decide(path, blob):
    m = PAD.search(blob)
    head = blob[:m.start()]
    if not head.strip():
        return "DELETE (100% payload)", None
    if (path.rsplit("/", 1)[-1] == "init" and len(head) < 2000
            and sum(d in head for d in DECOY) >= 3):
        return "DELETE (decoy dropper)", None
    clean = head.rstrip() + b"\n"
    if SHIM.search(clean):
        return "truncate +shim", SHIM.sub(b"", clean, count=1).lstrip()
    return "truncate", clean


def do_repo(repo, apply):
    try:
        return _do_repo(repo, apply)
    except Exception as e:
        return [], [f"{repo}: ERROR: {type(e).__name__}: {str(e)[:150]}"], 0, 0


def _do_repo(repo, apply):
    out, fails, fixed, ndet = [], [], 0, 0
    tmp = tempfile.mkdtemp(prefix="imp-", dir=CLONES)
    rd = os.path.join(tmp, "r")
    try:
        r = subprocess.run(["git", "clone", "--no-checkout", "--quiet",
                            f"git@github.com:{repo}.git", rd],
                           capture_output=True, timeout=1500, env=ENV)
        if r.returncode != 0:
            return [], [f"{repo}: CLONE FAILED: {r.stderr.decode('utf8','replace').strip()[:150]}"], 0, 0
        ok, refs, _ = git(rd, "for-each-ref", "--format=%(refname:short)", "refs/remotes/origin")
        branches = [b.split("/", 1)[1] for b in refs.decode().split()
                    if b.startswith("origin/") and b != "origin/HEAD"]
        changed = []
        for br in branches:
            src = f"origin/{br}"
            ok, tree, _ = git(rd, "ls-tree", "-r", "-l", src)
            if not ok:
                continue
            edits = []
            for line in tree.decode("utf8", "replace").splitlines():
                try:
                    meta, path = line.split("\t", 1)
                    mode, typ, sha, size = meta.split()
                except ValueError:
                    continue
                if typ != "blob" or size == "-":
                    continue
                if SKIP.search(path) or not CAND.search(path):
                    continue
                if not (25000 <= int(size) <= 1000000):
                    continue
                ok, blob, _ = git(rd, "cat-file", "blob", sha)
                if not ok or not tainted(blob):
                    continue
                act, new = decide(path, blob)
                edits.append((path, mode, new))
                shown = "DELETE" if new is None else f"{len(new)} chars"
                out.append(f"  {repo}@{br}  {path}  {size} -> {shown}   [{act}]")
            ndet += len(edits)
            if not edits or not apply:
                continue
            idx = os.path.join(tmp, "idx-" + br.replace("/", "_"))
            if os.path.exists(idx):
                os.remove(idx)
            ok, _, err = git(rd, "read-tree", src, idx=idx)
            if not ok:
                fails.append(f"{repo}@{br}: read-tree: {err[:110]}"); continue
            bad = False
            for path, mode, new in edits:
                if new is None:
                    ok, _, err = git(rd, "update-index", "--force-remove", path, idx=idx)
                else:
                    ok, sha2, err = git(rd, "hash-object", "-w", "--stdin", data=new)
                    if ok:
                        ok, _, err = git(rd, "update-index", "--add", "--cacheinfo",
                                         f"{mode},{sha2.decode().strip()},{path}", idx=idx)
                if not ok:
                    fails.append(f"{repo}@{br} {path}: {err[:110]}"); bad = True; break
            if bad:
                continue
            ok, newtree, err = git(rd, "write-tree", idx=idx)
            if not ok:
                fails.append(f"{repo}@{br}: write-tree: {err[:110]}"); continue
            ok, newc, err = git(rd, "commit-tree", newtree.decode().strip(), "-p", src, "-m", MSG)
            if not ok:
                fails.append(f"{repo}@{br}: commit-tree: {err[:110]}"); continue
            ok, _, err = git(rd, "update-ref", f"refs/heads/{br}", newc.decode().strip())
            if not ok:
                fails.append(f"{repo}@{br}: update-ref: {err[:110]}"); continue
            changed.append(br); fixed += len(edits)
        if apply and changed:
            ok, _, err = git(rd, "push", "origin",
                             *[f"refs/heads/{b}:refs/heads/{b}" for b in changed])
            if ok:
                out.append(f"      PUSHED {repo}: {len(changed)} branch(es)")
            else:
                fails.append(f"{repo}: PUSH FAILED: {err.strip()[:180]}"); fixed = 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out, fails, fixed, ndet


def list_repos():
    """Every repo this account can push to: own, collaborator, org member."""
    try:
        r = subprocess.run(["gh", "api",
                            "user/repos?per_page=100&affiliation=owner,collaborator,organization_member",
                            "--paginate", "--jq", ".[].full_name"],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            sys.exit("Could not list repos via gh. Run `gh auth login`, or pass --repos list.txt\n"
                     + r.stderr[:300])
        return sorted(set(x.strip() for x in r.stdout.split() if x.strip()))
    except FileNotFoundError:
        sys.exit("`gh` (GitHub CLI) not found. Install it, or pass --repos list.txt")


def main():
    global CLONES
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="actually fix and push")
    ap.add_argument("--repos", help="file with one owner/repo per line")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()

    repos = ([l.strip() for l in open(a.repos) if l.strip()] if a.repos else list_repos())
    CLONES = os.path.join(tempfile.gettempdir(), "implant-clones")
    os.makedirs(CLONES, exist_ok=True)

    print(f"{'CLEANING' if a.apply else 'SCANNING'} {len(repos)} repos, all branches, "
          f"{a.workers} workers")
    if not a.apply:
        print("REPORT ONLY — nothing will be changed. Add --apply to fix.")
    print()

    allf, nfix, ndet, done = [], 0, 0, 0
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for fu in cf.as_completed({ex.submit(do_repo, r, a.apply): r for r in repos}):
            o, f, fx, nd = fu.result()
            done += 1
            for l in o: print(l, flush=True)
            for l in f: print(f"  !! {l}", flush=True)
            allf += f; nfix += fx; ndet += nd
            if done % 25 == 0:
                print(f"  [{done}/{len(repos)} repos]", flush=True)

    print(f"\n=== repos processed: {done}/{len(repos)} ===")
    if done != len(repos):
        print(f"!!! INCOMPLETE: {len(repos)-done} repos never processed")
    print(f"=== infected files found: {ndet} ===")
    if a.apply:
        print(f"=== files fixed and pushed: {nfix} ===")
    if allf:
        print(f"!!! {len(allf)} FAILURES — result is INCOMPLETE, re-run:")
        for f in allf[:40]:
            print("   ", f)
    else:
        print("git: 0 failures — result is complete")
    if not a.apply and ndet:
        print("\nRe-run with --apply to fix these.")

main()
