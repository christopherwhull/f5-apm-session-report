# f5-apm-session-report

Finds every F5 BIG-IP APM (remote access) session, past and current, for an Active Directory user and writes the matching log lines to `/shared/session-reports/<userid>/<sessionid>/`.

## Usage

Run on the BIG-IP as root (or a user that can read `/var/log` and run `sessiondump`):

```bash
./f5-apm-session-report.sh <AD_USERNAME>
```

`DOMAIN\user` and `user@domain` are accepted; the bare user name is used.

## Output

- `summary.txt` — one line per session: ID, state (ACTIVE/ended), first and last seen, client IP
- `<sessionid>/apm.log.txt` — every APM log line for the session, from live and rotated logs
- `<sessionid>/session-info.txt` — per-session summary
- For active sessions: `session-variables.txt` (from `sessiondump`) and `access-info.txt` (from `tmsh show apm access-info`)
