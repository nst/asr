## Apple Security portal - Unofficial Client

Wondering which status have changed on Apple Security portal?

<img src="notification.png" width="400" />

#### Authentication

- login on security.apple.com
- inspect response headers
- copy `myacinfo` and `session` cookies
- set environment variables

      export MYACINFO="..."
      export ASP_SESSION="..."

#### Polling

    python3 asp.py --state asp.json

    [2026-12-23 17:59:53] Last poll OK, no change.

#### List every entry

    python3 asp.py --list

#### Disclaimer

This tool is neither developed nor endorsed by Apple.
