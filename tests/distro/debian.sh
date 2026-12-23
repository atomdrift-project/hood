#!/bin/sh
# Debian: apt and apt-get, as root, so apt's methods drop to `_apt` and have to
# read hood's CA as that user.
. "$(dirname "$0")/common.sh"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
	build-essential ca-certificates cmake clang perl git curl rustup
install_rust
PATH="$HOME/.cargo/bin:$PATH"
run_tests "$HOOD_REQUIRE_TOOL_INTEGRATION"
