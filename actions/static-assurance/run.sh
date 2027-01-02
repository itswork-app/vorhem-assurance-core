#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'assurance: Linux x86_64 only' >&2; exit 2; }
SCRIPT_DIR="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Test the target boundary before requesting any public dependency.
python3 -I "$SCRIPT_DIR/validate-target.py" >/dev/null
TEMP="$(cd -P -- "${RUNNER_TEMP:?}" && pwd)"
SCRATCH="$(mktemp -d "$TEMP/assurance.XXXXXXXX")"
CARGO_CWD=
cleanup() {
    rm -rf -- "$SCRATCH"
    if [[ -n "$CARGO_CWD" ]]; then rm -rf -- "$CARGO_CWD"; fi
}
trap cleanup EXIT
mkdir -m 700 "$SCRATCH/home" "$SCRATCH/report" "$SCRATCH/tool" "$SCRATCH/cargo"
# Cargo reads .cargo/config{,.toml} from its working directory and every
# ancestor, even with an isolated CARGO_HOME. RUNNER_TEMP may have its own
# ancestor config. Use a fresh independent directory at a fixed Linux root,
# not a caller-supplied TMPDIR; fail closed if even that ancestry is polluted.
CARGO_CWD="$(mktemp -d /tmp/assurance-cargo.XXXXXXXX)"
validate_cargo_context() {
    python3 -I "$SCRIPT_DIR/validate-cargo-context.py" "$CARGO_CWD" "$SCRATCH/cargo" "$GITHUB_WORKSPACE"
}
validate_cargo_context
readonly PIN=a7b90e8cab4b1c007494d0f2b06a9925e949a31b
readonly TOOLCHAIN=1.101.0
readonly REMOTE=https://github.com/itswork-app/vorhem-assurance-core.git
cd -P -- "$SCRATCH"
# Fresh, isolated build: no ambient Git selectors, credential helpers,
# Cargo config/target directory or caller Rust compiler/build overrides.
# The trusted runner PATH, network proxy and CA settings are explicit inputs.
BUILD_ENV=(env -i "PATH=$PATH" "HOME=$SCRATCH/home" "LC_ALL=C"
    "RUSTUP_HOME=$SCRATCH/rustup" "CARGO_HOME=$SCRATCH/cargo"
    "CARGO_TARGET_DIR=$SCRATCH/build" "GIT_CONFIG_NOSYSTEM=1"
    "GIT_CONFIG_GLOBAL=/dev/null" "GIT_TERMINAL_PROMPT=0")
for key in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy SSL_CERT_FILE SSL_CERT_DIR; do
    if [[ -v "$key" ]]; then BUILD_ENV+=("$key=${!key}"); fi
done
printf 'assurance: build approved verifier %s with Rust %s\n' "$PIN" "$TOOLCHAIN"
# Do not print raw remote/build logs, which may contain environment details.
if ! "${BUILD_ENV[@]}" git init --quiet --template= "$SCRATCH/tool" >"$SCRATCH/git.log" 2>&1 ||
   ! "${BUILD_ENV[@]}" git -C "$SCRATCH/tool" fetch --quiet --depth=1 --no-tags "$REMOTE" "$PIN" >>"$SCRATCH/git.log" 2>&1 ||
   ! "${BUILD_ENV[@]}" git -C "$SCRATCH/tool" -c core.hooksPath=/dev/null checkout --quiet --detach "$PIN" >>"$SCRATCH/git.log" 2>&1; then
    echo 'assurance: pinned verifier fetch failed' >&2
    exit 2
fi
[[ "$("${BUILD_ENV[@]}" git -C "$SCRATCH/tool" rev-parse HEAD)" == "$PIN" ]] || exit 4
[[ "$("${BUILD_ENV[@]}" git -C "$SCRATCH/tool" rev-parse HEAD^{tree})" == a61e2b9dbdb55e5e3e5a7ac84bdae3689cafe4c3 ]] || exit 4
[[ -z "$("${BUILD_ENV[@]}" git -C "$SCRATCH/tool" status --porcelain=v1 --untracked-files=all)" ]] || exit 4
cd -P -- "$CARGO_CWD"
if ! "${BUILD_ENV[@]}" rustup toolchain install "$TOOLCHAIN" --profile minimal --no-self-update >"$SCRATCH/build.log" 2>&1; then
    # One bounded retry for a transient public-network failure; never fall back to a different toolchain.
    sleep 2
    if ! "${BUILD_ENV[@]}" rustup toolchain install "$TOOLCHAIN" --profile minimal --no-self-update >>"$SCRATCH/build.log" 2>&1; then
        echo 'assurance: pinned toolchain installation failed' >&2
        exit 2
    fi
fi
# Invoke the installed toolchain binaries directly; rustup proxy shims are
# intentionally absent from the fresh CARGO_HOME.
BIN="$SCRATCH/rustup/toolchains/$TOOLCHAIN-x86_64-unknown-linux-gnu/bin"
[[ -x "$BIN/cargo" && -x "$BIN/rustc" ]] || exit 4
RUST_VERSION="$("${BUILD_ENV[@]}" "$BIN/rustc" --version)"
[[ "$RUST_VERSION" == "rustc $TOOLCHAIN "* ]] || exit 4
# An absolute manifest selects only the pinned source; it does not change
# Cargo's config-discovery cwd. Check both invocations and CARGO_HOME.
validate_cargo_context
if ! "${BUILD_ENV[@]}" "PATH=$BIN:$PATH" "RUSTC=$BIN/rustc" "$BIN/cargo" fetch --manifest-path "$SCRATCH/tool/Cargo.toml" --locked >>"$SCRATCH/build.log" 2>&1; then
    echo 'assurance: locked dependency fetch failed' >&2
    exit 2
fi
validate_cargo_context
if ! "${BUILD_ENV[@]}" "PATH=$BIN:$PATH" "RUSTC=$BIN/rustc" "$BIN/cargo" build --manifest-path "$SCRATCH/tool/Cargo.toml" --workspace --locked --offline >>"$SCRATCH/build.log" 2>&1; then
    echo 'assurance: offline locked build failed' >&2
    exit 2
fi
VA="$SCRATCH/build/debug/vorhem-assurance"
[[ -x "$VA" && -f "$VA" && ! -L "$VA" ]] || exit 4
VERSION="$("${BUILD_ENV[@]}" "$VA" version)"
[[ "${VERSION%%$'\n'*}" == 'vorhem-assurance 0.1.0-alpha.28' ]] || exit 4
cd -P -- "$SCRATCH"
# No token or proxy variables are needed by the offline assessment itself.
env -i "PATH=$PATH" "HOME=$SCRATCH/home" "LC_ALL=C" \
    "GITHUB_WORKSPACE=$GITHUB_WORKSPACE" "RUNNER_TEMP=$RUNNER_TEMP" \
    "ASSURANCE_TARGET_PATH=$ASSURANCE_TARGET_PATH" "ASSURANCE_TARGET_SHA=$ASSURANCE_TARGET_SHA" \
    "ASSURANCE_REPOSITORY_LABEL=$ASSURANCE_REPOSITORY_LABEL" \
    bash "$SCRIPT_DIR/gate.sh" "$VA" "$SCRATCH/report"
