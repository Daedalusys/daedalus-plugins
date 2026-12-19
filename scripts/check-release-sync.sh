#!/usr/bin/env bash
# Gate: daedalus-plugins main must not get ahead of the latest release.
#
# Why: the core CI image build fetches with `gh release download --pattern
# '*.plugin.zip'`, which reads release assets, not main source. When a plugin fix
# merges into main without a release, the image ships old binaries — and the
# on-device gate then fails on those old binaries, making the fix look
# ineffective (this really happened).
#
# The criterion is git ancestry rather than timestamps: the release's
# publishedAt and commit times disagree after rebase / delayed release, and
# comparing times produces false reds and false greens.
#
# Exit codes: 0 in sync / 1 main ahead of release / 2 indeterminate (no release,
# gh failure, parse failure). Exit code 2 is always treated as failure: a
# fail-open gate is no gate at all.
set -uo pipefail

MAIN_REF="${MAIN_REF:-origin/main}"
REPO="${REPO:-Daedalusys/daedalus-plugins}"

die() { printf '%s\n' "$*" >&2; exit 2; }

# The release targetCommitish may be a sha or a branch name (the form recorded
# by gh release create --target). A branch name must be resolved to a sha first
# or it never matches — this is the easiest form to miss.
resolve_release_commit() {
    local raw="$1" sha
    [ -n "$raw" ] || return 1
    if sha="$(git rev-parse --verify --quiet "${raw}^{commit}" 2>/dev/null)"; then
        printf '%s\n' "$sha"; return 0
    fi
    # CI checkouts only keep refs/remotes/origin/*: a bare branch name
    # (gh release create --target main) must also try the remote-tracking ref, or
    # this form never resolves in Actions.
    if sha="$(git rev-parse --verify --quiet "refs/remotes/origin/${raw}^{commit}" 2>/dev/null)"; then
        printf '%s\n' "$sha"; return 0
    fi
    # The ref is absent locally (e.g. branch deleted / not fetched): resolve against the remote.
    if sha="$(git ls-remote "$REPO" "$raw" 2>/dev/null | head -1 | cut -f1)" && [ -n "$sha" ]; then
        printf '%s\n' "$sha"; return 0
    fi
    return 1
}

main_sha="$(git rev-parse --verify --quiet "${MAIN_REF}^{commit}" 2>/dev/null)" \
    || die "无法解析 $MAIN_REF(先 git fetch origin)"

if [ -n "${RELEASE_TAG:-}" ]; then
    tag="$RELEASE_TAG"
    target="$(gh release view "$tag" --repo "$REPO" --json targetCommitish --jq .targetCommitish 2>/dev/null)" \
        || die "读不到 release $tag 的 targetCommitish(无此 release / gh 无权限 / 网络失败)"
else
    # latest: also fetch the tag name so the report is actionable.
    # Capture before testing status: a process substitution's exit code does not
    # feed read's status, and if gh half-fails (prints content then exits nonzero)
    # read still gets one line — reading directly would record that failure as a
    # success.
    out="$(gh release view --repo "$REPO" --json tagName,targetCommitish \
        --jq '"\(.tagName) \(.targetCommitish)"' 2>/dev/null)" \
        || die "读不到 latest release —— 本仓可能尚无 release(先发 v0.0.1;主仓 gh release download 会 404),或 gh 无权限 / 网络失败。两种情形都视为失败。"
    # Add a newline and split here: read returns nonzero when the last line lacks
    # a trailing newline, which would misclassify a valid response as failure.
    read -r tag target <<<"$out"
fi

[ -n "${tag:-}" ] || die "本仓尚无 release —— 主仓 CI 的 gh release download 会失败。先发一个 vX.Y.Z"

rel_sha="$(resolve_release_commit "$target")" \
    || die "release $tag 的 targetCommitish='$target' 解析不成 commit(本地无该 ref 且远端也查不到)"

# Resolution only yields a sha literal; if the object it points at is not in the
# local object store, merge-base errors and degrades into a false red of "main
# ahead", so explicitly confirm the object exists first.
git cat-file -e "${rel_sha}^{commit}" 2>/dev/null \
    || die "release $tag 的锚点 $rel_sha 不在本地对象库(需 git fetch 该 ref 后再跑)"

# main's HEAD is already an ancestor of the release anchor (or is it) → in sync.
if git merge-base --is-ancestor "$main_sha" "$rel_sha" 2>/dev/null; then
    printf 'OK: main %s 已被 release %s(锚点 %s)覆盖\n' "${main_sha:0:8}" "$tag" "${rel_sha:0:8}"
    exit 0
fi

cat >&2 <<EOF
ERROR: main 领先于 latest release —— 镜像会取到旧插件二进制。

  main HEAD      : $main_sha
  latest release : $tag(锚点 $rel_sha)

后果:daedalus-core 的镜像构建 \`gh release download --pattern '*.plugin.zip'\` 取的是
$tag 的资产,main 上的插件改动**不会**进镜像。实机门禁随后会在旧二进制上判 FAIL,
看起来像"修复无效"(本轮 A6/A7-6 正是如此)。

处置:发一次新 release ——
  gh workflow run release.yml --repo $REPO -f tag=vX.Y.Z
(或 push 一个 v* tag)。发完本门禁会自动转绿。
EOF
exit 1
