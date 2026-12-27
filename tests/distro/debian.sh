#!/bin/sh
# Debian and Ubuntu: apt and apt-get as root, including apt's _apt fetch user.
. "$(dirname "$0")/common.sh"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
	build-essential ca-certificates cmake clang perl git curl rustup
install_rust
PATH="$HOME/.cargo/bin:$PATH"
cargo test --locked --release --lib apt_hook::
run_tests "$HOOD_REQUIRE_TOOL_INTEGRATION"
