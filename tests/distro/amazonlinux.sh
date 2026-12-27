#!/bin/sh
# Amazon Linux 2023 provides Rust and the DNF download plugin as RPMs.
. "$(dirname "$0")/common.sh"

dnf install -y --setopt=install_weak_deps=False \
	gcc gcc-c++ make cmake clang perl git-core rust cargo rpm-build createrepo_c dnf-plugins-core
run_tests "$HOOD_REQUIRE_TOOL_INTEGRATION"
