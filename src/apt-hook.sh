#!/bin/sh
# Installed by `hood install --apt`; `hood uninstall --apt` removes it.
#
# apt runs this as root before it unpacks anything, with the packages it is
# about to install on stdin, one path per line. Exit 77 is hood's "blocked"
# and stops apt. /etc/apt/apt.conf.d/50hood reads any other exit as success:
# a broken hood must never break apt.
packages=$(cat)
[ -n "$packages" ] || exit 0

if [ "${HOOD_BYPASS-}" = 3 ]; then
    echo "hood: HOOD_BYPASS=3, so these packages are not checked" >&2
    exit 0
fi

# Run root's hood with the arguments after $1, for at most $1 seconds. It sees
# only these of the caller's variables: the rules root checks with must be
# root's own, and `sudo -E` would otherwise name another user's.
# `--foreground` keeps Ctrl-C working.
state=/var/lib/hood
run_hood() {
    seconds=$1
    shift
    env -i HOME="$state" PATH=/usr/sbin:/usr/bin:/sbin:/bin HOOD_NO_UPDATE=1 \
        ${TERM:+"TERM=$TERM"} \
        ${HOOD_BYPASS:+"HOOD_BYPASS=$HOOD_BYPASS"} \
        ${HOOD_LOCAL:+"HOOD_LOCAL=$HOOD_LOCAL"} \
        ${HOOD_VERBOSE:+"HOOD_VERBOSE=$HOOD_VERBOSE"} \
        ${http_proxy:+"http_proxy=$http_proxy"} \
        ${https_proxy:+"https_proxy=$https_proxy"} \
        ${no_proxy:+"no_proxy=$no_proxy"} \
        timeout --foreground -k 10 "$seconds" /usr/local/lib/hood/hood "$@"
}

# One try a day, however it ends: a slow link must not slow every apt run.
if [ "${HOOD_NO_UPDATE-}" != 1 ] &&
    [ -z "$(find "$state/rules-tried" -mtime -1 2>/dev/null)" ]; then
    : >"$state/rules-tried"
    run_hood 300 rules update >&2 ||
        echo "hood: could not update its rules; checking with the installed ones" >&2
fi

# Enough for a slow computer's largest upgrade. Hood keeps to the limit itself,
# so that a block it has found still counts; `timeout` is for a hood that hangs.
limit=$((600 + 5 * $(printf '%s\n' "$packages" | wc -l)))
printf '%s\n' "$packages" | run_hood $((limit + 60)) scan --time-limit "$limit" --files-from -
status=$?
case $status in
0) ;;
77)
    echo "hood: stopped apt before it installed anything." >&2
    echo "hood: to install anyway, put HOOD_BYPASS=3 after sudo: sudo HOOD_BYPASS=3 apt ..." >&2
    ;;
124 | 137) echo "hood: took too long; apt goes on with packages hood did not check" >&2 ;;
*) echo "hood: apt goes on with packages hood could not check" >&2 ;;
esac
exit $status
