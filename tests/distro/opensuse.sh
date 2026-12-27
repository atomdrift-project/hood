#!/bin/sh
# openSUSE Tumbleweed: zypper, as root.
. "$(dirname "$0")/common.sh"

# Keep the base image and installed tools on the same Tumbleweed snapshot.
# Mixing snapshots can leave rpmbuild with an incompatible Lua runtime.
zypper --non-interactive dup --no-recommends
zypper --non-interactive install --no-recommends \
	gcc gcc-c++ make cmake clang perl git curl openssl rustup rpm-build createrepo_c
install_rust
PATH="$HOME/.cargo/bin:$PATH"
run_tests "$HOOD_REQUIRE_TOOL_INTEGRATION"
