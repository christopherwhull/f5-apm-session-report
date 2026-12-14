# f5-apm-session-report

Finds every F5 BIG-IP APM (remote access / VPN) session for an Active Directory user, both past and currently active, and saves the matching log lines and session details to a folder per session.

Use it to answer questions like "when did this user connect, from where, and what happened in the session?"

## Requirements

- F5 BIG-IP with APM, run from the BIG-IP's bash shell (not `tmsh`)
- Root, or a user that can read `/var/log` and run `sessiondump`
- `zgrep` (standard on BIG-IP)

## Install

Copy the script to the BIG-IP and make it executable:

```bash
scp f5-apm-session-report.sh root@<bigip>:/shared/scripts/
ssh root@<bigip>
chmod 750 /shared/scripts/f5-apm-session-report.sh
```

If you edited the script on Windows, strip Windows line endings before running it:

```bash
sed -i 's/\r$//' /shared/scripts/f5-apm-session-report.sh
```

## Usage

```bash
./f5-apm-session-report.sh <AD_USERNAME>
```

`jdoe`, `CORP\jdoe` and `jdoe@corp.example.com` all work: the domain is stripped and the name is lower-cased.

Example:

```
# ./f5-apm-session-report.sh CORP\\jdoe
Searching logs for user 'jdoe'...
Found 3 session(s). Writing reports to /shared/session-reports/jdoe
  1a2b3c4d  ended  (412 lines)
  5e6f7a8b  ended  (388 lines)
  9c0d1e2f  ACTIVE  (97 lines)

Done. Summary: /shared/session-reports/jdoe/summary.txt
```

## Output

Everything is written under `/shared/session-reports/<userid>/`:

| File | Contents |
|---|---|
| `summary.txt` | One line per session: session ID, state (ACTIVE or ended), first seen, last seen, client IP |
| `<sessionid>/apm.log.txt` | Every APM log line for the session, oldest first |
| `<sessionid>/session-info.txt` | Session summary: user, state, first and last seen, client IP, line count |
| `<sessionid>/session-variables.txt` | Active sessions only: all session variables from `sessiondump` |
| `<sessionid>/access-info.txt` | Active sessions only: output of `tmsh show apm access-info <sessionid>` |

Files are created with `umask 027`, so other users on the box can't read them.

## How it works

1. **Past sessions:** searches `/var/log/apm*`, including rotated `.gz` archives, for lines that log the user name, and pulls out the 8-character session ID from each.
2. **Current sessions:** reads the session database with `sessiondump --allkeys` and finds sessions whose `session.logon.last.username` matches.
3. For each session ID found, collects every APM log line for that session and writes the files above.

## Limits

- Only sessions still in the local logs are found. Once logs rotate off the box, older sessions are gone; check your syslog server or SIEM for those.
- Only searches this BIG-IP. In an HA pair or a cluster, run it on each unit.
- Client IP is taken from the first IP found in the session's log lines or variables; it may be missing for sessions that failed early.

## Documentation

A full HTML documentation page is in [`docs/index.html`](docs/index.html). Download it and open it in a browser.
