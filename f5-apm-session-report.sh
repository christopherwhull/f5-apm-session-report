#!/bin/bash
#
# f5-apm-session-report.sh
# Find every APM (remote access) session, past and current, for an AD user on an
# F5 BIG-IP, and write the matching log lines to:
#   /shared/session-reports/<userid>/<sessionid>/
#
# Usage: ./f5-apm-session-report.sh <AD_USERNAME>
#        (DOMAIN\user and user@domain are accepted; the bare user name is used)
#
# Run as root (or a user that can read /var/log and run sessiondump).
#
# Author   : Christopher Hull
# Created  : 2026-12-11
# Version  : 1.0
#
# Requires : zgrep (mandatory); sessiondump and tmsh (for active sessions;
#            without sessiondump only past sessions are reported)
#
# Exit codes:
#   0  report written, or no sessions found for the user
#   1  bad arguments, invalid user name, zgrep missing, output dir not
#      writable, or no APM logs in /var/log

set -u
umask 027

LOG_DIR="/var/log"
OUT_BASE="/shared/session-reports"

if [ $# -ne 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 <AD_USERNAME>" >&2
    exit 1
fi

# Normalise: strip DOMAIN\ and @domain, lower-case
RAW="$1"
USERID="${RAW##*\\}"
USERID="${USERID%%@*}"
USERID="$(echo "$USERID" | tr 'A-Z' 'a-z')"

if ! echo "$USERID" | grep -Eq '^[a-z0-9._$-]{1,64}$'; then
    echo "Invalid username: $RAW" >&2
    exit 1
fi

command -v zgrep >/dev/null 2>&1 || { echo "zgrep not found" >&2; exit 1; }

# Escape the user name for use in a regex. The check above allows only
# a-z 0-9 . _ $ -, and of those only "." and "$" are regex metacharacters,
# so they are the only ones that need a backslash.
USER_RE="$(echo "$USERID" | sed 's/[.$]/\\&/g')"
USER_OUT="${OUT_BASE}/${USERID}"
mkdir -p "$USER_OUT" || { echo "Cannot create $USER_OUT" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Log files to search: only /var/log (live + rotated .gz archives), read with
# zgrep. Oldest first by mtime so output is chronological: `ls -1tr` puts the
# rotated apm.N.gz archives before the live "apm" file.
# Assumes file names contain no spaces, which holds for /var/log on BIG-IP.
list_logs() {
    find "$LOG_DIR" -maxdepth 1 -type f -name "${1}*" 2>/dev/null \
        | xargs -r ls -1tr 2>/dev/null
}
APM_LOGS="$(list_logs apm)"
[ -n "$APM_LOGS" ] || { echo "No apm logs found in $LOG_DIR" >&2; exit 1; }

echo "Searching logs for user '${USERID}'..."

# ---------------------------------------------------------------------------
# 1. Past sessions: from APM logs. Typical lines:
#   ... /Common/ap_vpn:Common:5a3f1b2c: Username 'jdoe'
#   ... /Common/ap_vpn:Common:5a3f1b2c: Received User-Agent ...
#   ... /Common/ap_vpn:Common:5a3f1b2c: Session variable 'session.logon.last.username' set to 'jdoe'
# The session ID is the 8 hex chars after "<partition>:".
#
# Pattern: a "username"-style keyword, then any non-alphanumeric characters
# (quotes, spaces, "set to"), then the user name with optional quotes. The
# trailing ([^a-z0-9._-]|$) requires the name to end there, so "jdoe" does not
# match "jdoe2" or "jdoe.admin".
# ---------------------------------------------------------------------------
for f in $APM_LOGS; do
    zgrep -hiE "(username|logon\.last\.username|user ?name)[^a-z0-9]*'?${USER_RE}'?([^a-z0-9._-]|$)" "$f" 2>/dev/null
done | grep -oE ':[A-Za-z0-9_.-]+:[0-9a-f]{8}:' | grep -oE '[0-9a-f]{8}:$' | tr -d ':' \
    > "$TMP/past_sids"

# ---------------------------------------------------------------------------
# 2. Current sessions: from the session DB
# ---------------------------------------------------------------------------
: > "$TMP/current_sids"
if command -v sessiondump >/dev/null 2>&1; then
    # sessiondump lines look like:
    #   5a3f1b2c.session.logon.last.username 4 jdoe
    # i.e. <sessionid>.<variable> <value length> <value>. The session ID is
    # everything before the first dot.
    sessiondump --allkeys 2>/dev/null > "$TMP/sessiondump_all"
    grep -iE "\.session\.logon\.last\.username [0-9]+ ${USER_RE}\$" "$TMP/sessiondump_all" \
        | awk -F. '{print $1}' | grep -oE '^[0-9a-f]{8}$' >> "$TMP/current_sids"
else
    echo "WARNING: sessiondump not found - current sessions cannot be checked" >&2
fi

sort -u "$TMP/past_sids" "$TMP/current_sids" > "$TMP/all_sids"
TOTAL=$(wc -l < "$TMP/all_sids")

if [ "$TOTAL" -eq 0 ]; then
    echo "No sessions found for '${USERID}'."
    echo "$(date '+%F %T') no sessions found for ${USERID}" > "${USER_OUT}/summary.txt"
    exit 0
fi

echo "Found ${TOTAL} session(s). Writing reports to ${USER_OUT}"

SUMMARY="${USER_OUT}/summary.txt"
{
    echo "APM session report"
    echo "User      : ${USERID}"
    echo "Host      : $(hostname)"
    echo "Generated : $(date '+%F %T %Z')"
    echo
    printf '%-10s %-8s %-20s %-20s %s\n' "SESSION" "STATE" "FIRST SEEN" "LAST SEEN" "CLIENT IP"
} > "$SUMMARY"

while read -r SID; do
    [ -z "$SID" ] && continue
    SDIR="${USER_OUT}/${SID}"
    mkdir -p "$SDIR"

    # APM log lines for this session. Matches the session ID anywhere in the
    # line; an 8-hex-digit ID is unique enough in practice, but an unrelated
    # line containing the same 8 characters can occasionally slip in.
    for f in $APM_LOGS; do zgrep -h "$SID" "$f" 2>/dev/null; done > "$SDIR/apm.log.txt"

    # Current session? dump its variables
    STATE="ended"
    if grep -qx "$SID" "$TMP/current_sids"; then
        STATE="ACTIVE"
        grep "^${SID}\." "$TMP/sessiondump_all" > "$SDIR/session-variables.txt"
        tmsh show apm access-info "$SID" > "$SDIR/access-info.txt" 2>&1 || true
    fi

    # First/last seen: the syslog timestamp (first three fields, e.g.
    # "Dec 14 09:15:02"). Syslog has no year, so sessions in logs that span
    # New Year can't be told apart by date alone.
    FIRST=$(head -1 "$SDIR/apm.log.txt" | awk '{print $1,$2,$3}')
    LAST=$(tail -1  "$SDIR/apm.log.txt" | awk '{print $1,$2,$3}')
    # Client IP: best guess - the first IPv4 address found after one of these
    # markers in the log lines or session variables. Can be empty, e.g. for
    # sessions that failed before the client info was logged.
    CIP=$(grep -oE "(client IP|Received client info|session.user.clientip)[^0-9]*([0-9]{1,3}\.){3}[0-9]{1,3}" \
            "$SDIR/apm.log.txt" "$SDIR/session-variables.txt" 2>/dev/null \
          | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1)

    {
        echo "Session : $SID"
        echo "User    : $USERID"
        echo "State   : $STATE"
        echo "First   : ${FIRST:-n/a}"
        echo "Last    : ${LAST:-n/a}"
        echo "ClientIP: ${CIP:-n/a}"
        echo "Lines   : $(wc -l < "$SDIR/apm.log.txt")"
    } > "$SDIR/session-info.txt"

    printf '%-10s %-8s %-20s %-20s %s\n' "$SID" "$STATE" "${FIRST:-n/a}" "${LAST:-n/a}" "${CIP:-n/a}" >> "$SUMMARY"
    echo "  $SID  $STATE  ($(wc -l < "$SDIR/apm.log.txt") lines)"
done < "$TMP/all_sids"

echo
echo "Done. Summary: $SUMMARY"
