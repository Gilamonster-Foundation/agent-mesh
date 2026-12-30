#!/bin/bash
# Scope tests for .githooks/pre-push (PREPUSH_PLAN_ONLY=1: plans, no cargo).
# Run: .githooks/test-pre-push.sh  or  just test-hook. The hook runs it when it
# changes. Everything happens in a throwaway clone of this repo with its own
# bare origin; the git environment a hook inherits is cleared first so this can
# never touch the repository it was started from.
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
for v in $(git rev-parse --local-env-vars); do unset "$v"; done
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone -q --local "$here" "$tmp/r" || exit 1
cd "$tmp/r" || exit 1
# macOS mktemp can report /var where Git resolves the same directory under /private.
[ "$(git rev-parse --show-toplevel)" -ef "$tmp/r" ] || { echo "not in the scratch clone"; exit 1; }
git init -q --bare "$tmp/o.git"
git remote set-url origin "$tmp/o.git"
git checkout -q -b work
git push -q origin HEAD:refs/heads/main && git fetch -q origin
base=$(git rev-parse HEAD)
ZERO=0000000000000000000000000000000000000000
hook="$here/.githooks/pre-push"
bash=$(command -v bash)

commit() { # commit <file> : append a line, commit, print sha
    mkdir -p "$(dirname "$1")" && echo "// t" >>"$1" && git add "$1" && git commit -qm "t $1" && git rev-parse HEAD
}
out="" rc=0
run() { # run <ref lines...>. Sets out, rc.
    out=$(printf '%s\n' "$@" | env PREPUSH_PLAN_ONLY=1 PATH="$hook_path" "$bash" "$hook" origin 2>&1)
    rc=$?
}
hook_path=$PATH
fail=0
check() { # check <name> <ok-condition-result>
    if [ "$2" = 0 ]; then echo "ok   $1"; else echo "FAIL $1: rc=$rc out='$out'"; fail=1; fi
}
plan_is() { grep -Eq "^PLAN $1\$" <<<"$out"; check "$2" $?; }
plan_has() { grep -E "^PLAN" <<<"$out" | grep -Eq "$1"; check "$2" $?; }
plan_lacks() { ! grep -E "^PLAN" <<<"$out" | grep -Eq "$1"; check "$2" $?; }
refused() { [ "$rc" != 0 ] && grep -q "$1" <<<"$out" && ! grep -q '^PLAN' <<<"$out"; check "$2" $?; }
at() { git checkout -q --detach "$1"; }

docs=$(commit docs/note.md)
flock=$(commit agent-mesh-flock/src/lib.rs)
data=$(commit agent-mesh-flock/src/data.bin)
lock=$(commit Cargo.lock)
leaf=$(commit agent-mesh-ratchet/src/lib.rs)
proto=$(commit agent-mesh-protocol/src/lib.rs)

at "$leaf"
run "refs/heads/w $docs refs/heads/w $base"
plan_is skip "docs-only push skips (even when not HEAD)"
run "(delete) $ZERO refs/heads/w $docs"
plan_is skip "branch deletion skips"
run "refs/tags/v1 $leaf refs/tags/v1 $ZERO"
plan_is skip "tag push skips"

at "$flock"
run "refs/heads/w $flock refs/heads/w $docs"
plan_has 'agent-mesh-flock .*agent-mesh-flock-server' "flock change -> flock + rdeps"
plan_has 'agent-mesh-cli' "rdeps include the cli"
plan_lacks 'agent-mesh-protocol|transport-ssh' "...and not unrelated crates"
run "refs/heads/new $flock refs/heads/new $ZERO"
plan_has 'agent-mesh-flock' "new branch measured from origin/main"

at "$data"
run "refs/heads/w $data refs/heads/w $flock"
plan_has 'agent-mesh-flock' "a fixture-only change (include_bytes) selects its crate"

at "$lock"
run "refs/heads/w $lock refs/heads/w $data"
plan_is full "Cargo.lock -> whole tree"

at "$leaf"
run "refs/heads/w $leaf refs/heads/w $lock"
plan_is 'crates: agent-mesh-ratchet' "leaf crate -> only itself"

run "refs/heads/w $leaf refs/heads/w deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
plan_is full "unknown remote sha -> whole tree, never a skip"

git remote set-url origin /nonexistent
git update-ref -d refs/remotes/origin/main
run "refs/heads/new $leaf refs/heads/new $ZERO"
plan_is full "no merge-base for a new branch -> whole tree"
git remote set-url origin "$tmp/o.git" && git fetch -q origin

# Include a space so splitting a PATH assignment fails the test on every OS.
mkdir "$tmp/fake tools"
real=$(command -v cargo)
# shellcheck disable=SC2016 # the script body expands later
printf '#!/bin/sh\n[ "$1" = metadata ] && exit 37\nexec "%s" "$@"\n' "$real" >"$tmp/fake tools/cargo"
chmod +x "$tmp/fake tools/cargo"
hook_path="$tmp/fake tools:$PATH"
run "refs/heads/w $leaf refs/heads/w $lock"
plan_is full "cargo metadata failing -> whole tree"

mkdir "$tmp/nojq"
for t in git cargo grep sort; do ln -s "$(command -v $t)" "$tmp/nojq/$t"; done
hook_path="$tmp/nojq"
run "refs/heads/w $leaf refs/heads/w $lock"
plan_is full "jq missing -> whole tree"
grep -q "'jq' not found" <<<"$out"
check "jq missing is explained" $?
hook_path=$PATH

at "$leaf"
run "refs/heads/w $flock refs/heads/w $docs"
refused "not the checked-out commit" "a non-HEAD code tip is refused"

echo x >untracked.txt
run "refs/heads/w $leaf refs/heads/w $lock"
refused "modified or untracked" "an untracked file is refused"
rm untracked.txt

run "refs/heads/a $flock refs/heads/a $docs" "refs/heads/b $leaf refs/heads/b $lock"
refused "one branch at a time" "two code tips are refused"

run "refs/tags/v1 $leaf refs/tags/v1 $ZERO" "(delete) $ZERO refs/heads/x $docs" "refs/heads/w $leaf refs/heads/w $lock"
plan_is 'crates: agent-mesh-ratchet' "tag + deletion + branch: only the branch counts"

# Cleanliness: whatever the user's git config says, and ignored inputs.
at "$proto"
git config status.showUntrackedFiles no
echo x >untracked.txt
run "refs/heads/w $proto refs/heads/w $leaf"
refused "modified or untracked" "an untracked file is refused even with showUntrackedFiles=no"
rm untracked.txt
git config --unset status.showUntrackedFiles

echo 'agent-mesh-transport-ssh/src/hidden.rs' >>.git/info/exclude
echo x >agent-mesh-transport-ssh/src/hidden.rs
run "refs/heads/w $proto refs/heads/w $leaf"
refused "ignored files that would build" "an ignored source file inside a crate is refused"
rm agent-mesh-transport-ssh/src/hidden.rs
echo hidden.txt >>.git/info/exclude
echo x >hidden.txt # a workspace-level input, e.g. include_str!("../../hidden.txt")
run "refs/heads/w $proto refs/heads/w $leaf"
refused "ignored files that would build" "an ignored root-level file is refused too"
rm hidden.txt
# An output-like ancestor name does not excuse consumed source (#[path] module).
echo 'dist/' >>.git/info/exclude
mkdir -p agent-mesh-transport-ssh/src/dist && echo x >agent-mesh-transport-ssh/src/dist/x.rs
run "refs/heads/w $proto refs/heads/w $leaf"
refused "ignored files that would build" "ignored source under a dist/ ancestor is refused"
rm -r agent-mesh-transport-ssh/src/dist
# ...nor does a cache-like name: Rust can #[path] into any directory.
mkdir -p agent-mesh-transport-ssh/src/__pycache__ && echo x >agent-mesh-transport-ssh/src/__pycache__/x.rs
run "refs/heads/w $proto refs/heads/w $leaf"
refused "ignored files that would build" "ignored source under a __pycache__ directory in a crate is refused"
rm -r agent-mesh-transport-ssh/src/__pycache__
mkdir -p agent-mesh-py/python/agent_mesh/__pycache__ && echo x >agent-mesh-py/python/agent_mesh/__pycache__/a.pyc
echo x >.DS_Store
run "refs/heads/w $proto refs/heads/w $leaf"
plan_has 'agent-mesh-protocol' "Python caches under agent-mesh-py/python and a .DS_Store file are fine"
rm -r agent-mesh-py/python/agent_mesh/__pycache__ .DS_Store
# A * is one path segment: egg-info right under agent-mesh-py, not under its src.
mkdir -p agent-mesh-py/x.egg-info && echo x >agent-mesh-py/x.egg-info/PKG
run "refs/heads/w $proto refs/heads/w $leaf"
plan_has 'agent-mesh-protocol' "agent-mesh-py/x.egg-info/ is fine"
rm -r agent-mesh-py/x.egg-info
mkdir -p agent-mesh-py/src/x.egg-info && echo x >agent-mesh-py/src/x.egg-info/a.rs
run "refs/heads/w $proto refs/heads/w $leaf"
refused "ignored files that would build" "agent-mesh-py/src/x.egg-info/ is refused (the * does not cross /)"
rm -r agent-mesh-py/src/x.egg-info
mkdir -p agent-mesh-transport-ssh/target && echo x >agent-mesh-transport-ssh/target/out
echo 'target/' >>.git/info/exclude
run "refs/heads/w $proto refs/heads/w $leaf"
plan_has 'agent-mesh-protocol' "ignored build output under a crate's target/ is fine"
rm -r agent-mesh-transport-ssh/target
mkdir target && echo x >target/out
run "refs/heads/w $proto refs/heads/w $leaf"
plan_has 'agent-mesh-protocol' "ignored output under the root target/ is fine"
rm -r target

# Ref order must not change the result: unknown baseline (code) + docs-only.
unknown="refs/heads/a $proto refs/heads/a deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
docsref="refs/heads/b $docs refs/heads/b $base"
run "$unknown" "$docsref"
plan_is full "unknown-baseline code ref then a docs-only ref"
run "$docsref" "$unknown"
plan_is full "the same refs in the other order"

# Execution mode with a mock cargo (metadata is real): a grep that exits 2
# must not shrink the scope.
mkdir "$tmp/exec"
# shellcheck disable=SC2016 # the script body expands later
printf '#!/bin/sh\n[ "$1" = metadata ] && exec "%s" "$@"\necho "$*" >>"%s/cargo.log"\n' "$real" "$tmp" >"$tmp/exec/cargo"
printf '#!/bin/sh\necho "grep: simulated failure" >&2\nexit 2\n' >"$tmp/exec/grep"
chmod +x "$tmp/exec/cargo" "$tmp/exec/grep"
out=$(printf '%s\n' "refs/heads/w $proto refs/heads/w $leaf" | env PATH="$tmp/exec:$PATH" "$bash" "$hook" origin 2>&1)
rc=$?
tested=$(grep '^test ' "$tmp/cargo.log")
[ "$rc" = 0 ] && [[ $tested == *"-p agent-mesh-protocol"* && $tested == *"-p agent-mesh-flock-server"* && $tested == *"-p agent-mesh-cli"* ]]
check "a failing grep cannot shrink the scope (execution mode)" $?
exit $fail
