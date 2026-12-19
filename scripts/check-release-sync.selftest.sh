#!/usr/bin/env bash
# Self-test for check-release-sync.sh decision logic: uses a fake gh and local git repos, no network.
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
fail=0
st() { if [ "$1" = "$2" ]; then printf '  PASS  %s\n' "$3"
       else printf '  FAIL  %s (期望 %s,实际 %s)\n' "$3" "$1" "$2"; fail=$((fail + 1)); fi }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q repo && cd repo
git config user.email t@t && git config user.name t
echo a > f && git add f && git commit -qm one
C1="$(git rev-parse HEAD)"
echo b >> f && git add f && git commit -qm two
C2="$(git rev-parse HEAD)"

# Fake gh: returns targetCommitish from FAKE_TARGET; on tagName requests returns
# one line "<tag> <target>" matching the real --json shape (the script's latest
# leg splits both fields with read).
mkdir -p "$tmp/bin"
cat > "$tmp/bin/gh" <<'EOS'
#!/usr/bin/env bash
case "$*" in
  *"release view"*)
    if [ "${FAKE_NO_RELEASE:-0}" = 1 ]; then echo "release not found" >&2; exit 1; fi
    case "$*" in
      *tagName*) printf 'v9.9.9 %s\n' "${FAKE_TARGET:-}" ;;
      *)         printf '%s\n' "${FAKE_TARGET:-}" ;;
    esac
    ;;
  *) exit 0 ;;
esac
EOS
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH"
# The self-test declares "no network": point REPO at a local repo so resolve's
# ls-remote fallback leg never calls out.
export REPO="$tmp/repo"

# 1) release anchored at main HEAD → in sync
out="$(FAKE_TARGET="$C2" MAIN_REF="$C2" bash "$HERE/check-release-sync.sh" 2>&1)" && rc=0 || rc=$?
st 0 "$rc" "release 锚点 == main → 一致(0)"

# 2) release anchored at an old commit while main has moved ahead → mismatch
out="$(FAKE_TARGET="$C1" MAIN_REF="$C2" bash "$HERE/check-release-sync.sh" 2>&1)" && rc=0 || rc=$?
st 1 "$rc" "main 领先 release → 失败(1)"
if ! printf '%s' "$out" | grep -q "$C1"; then
    printf '  FAIL  报告里应出现 release 锚点 sha,实得: %s\n' "$out"; fail=$((fail + 1))
fi

# 3) targetCommitish is a branch name → must resolve to that branch's current sha
FAKE_TARGET="HEAD" MAIN_REF="$C2" bash "$HERE/check-release-sync.sh" >/dev/null 2>&1 && rc=0 || rc=$?
st 0 "$rc" "targetCommitish 是分支名 → 解析后一致(0)"

# 4) no release → explicit failure (2), not allowed through
FAKE_NO_RELEASE=1 MAIN_REF="$C2" bash "$HERE/check-release-sync.sh" >/dev/null 2>&1 && rc=0 || rc=$?
st 2 "$rc" "无 release → 显式失败(2)"

# 5) cannot resolve release commit → explicit failure
FAKE_TARGET="nonexistent-ref" MAIN_REF="$C2" bash "$HERE/check-release-sync.sh" >/dev/null 2>&1 && rc=0 || rc=$?
st 2 "$rc" "targetCommitish 解析失败 → 显式失败(2)"

# 6) branch-name form + CI checkout form: only origin/main exists, no local main.
#    gh release create --target main records a bare branch name; actions/checkout
#    does not create a local branch. REPO points at a nonexistent path → the
#    ls-remote fallback leg must fail, proving resolution uses local
#    origin/<branch> rather than the network (CI has persist-credentials=false,
#    so the fallback leg is unreliable).
git init -q --bare "$tmp/remote.git"
git remote add origin "$tmp/remote.git"
git push -q origin "$C2:refs/heads/main"
git checkout -q --detach "$C1"
git update-ref -d refs/heads/main 2>/dev/null || true
git fetch -q origin
out="$(FAKE_TARGET="main" MAIN_REF="origin/main" REPO="$tmp/does-not-exist.git" \
       bash "$HERE/check-release-sync.sh" 2>&1)" && rc=0 || rc=$?
st 0 "$rc" "targetCommitish 是裸分支名(仅 origin/<branch> 存在)→ 解析后一致(0)"
if ! printf '%s' "$out" | grep -q "^OK:"; then
    printf '  FAIL  应打印 OK 行,实得: %s\n' "$out"; fail=$((fail + 1))
fi

# 7) The sha resolved from the remote is not in the local object store (branch
#    not fetched) → explicit failure (2); must not output the misleading "main
#    ahead" conclusion from a merge-base error.
git init -q "$tmp/other" && cd "$tmp/other"
git config user.email t@t && git config user.name t
echo o > g && git add g && git commit -qm other
git push -q "$tmp/remote.git" "HEAD:refs/heads/release-branch"
cd "$tmp/repo"
out="$(FAKE_TARGET="release-branch" MAIN_REF="origin/main" REPO="$tmp/remote.git" \
       bash "$HERE/check-release-sync.sh" 2>&1)" && rc=0 || rc=$?
st 2 "$rc" "release 锚点对象不在本地 → 显式失败(2)"

# 8) gh errors (exit 1) but stdout still has content → must explicitly fail (2),
#    and must not treat partial output as a conclusion. This is the most
#    realistic fail-open entry: HTTP 502 / rate limiting often print some JSON
#    then exit nonzero.
cat > "$tmp/bin/gh-broken" <<EOS
#!/usr/bin/env bash
printf 'v9.9.9 %s\n' "$C2"
echo "gh: HTTP 502" >&2
exit 1
EOS
chmod +x "$tmp/bin/gh-broken"
mkdir -p "$tmp/bin-broken" && cp "$tmp/bin/gh-broken" "$tmp/bin-broken/gh"
out="$(PATH="$tmp/bin-broken:$PATH" MAIN_REF="$C2" bash "$HERE/check-release-sync.sh" 2>&1)" && rc=0 || rc=$?
st 2 "$rc" "gh 非零退出但有输出 → 显式失败(2)"
if printf '%s' "$out" | grep -q "^OK:"; then
    printf '  FAIL  gh 失败时不得打印 OK,实得: %s\n' "$out"; fail=$((fail + 1))
fi

if [ "$fail" -eq 0 ]; then echo "RESULT: RELEASE-SYNC SELFTEST PASS"; exit 0; fi
echo "RESULT: RELEASE-SYNC SELFTEST FAIL ($fail)"; exit 1
