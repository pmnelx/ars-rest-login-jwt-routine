# BMC ITSM JWT Token Routine

Logs in to the BMC ITSM (Remedy/Helix) AR System REST API, stores the JWT in a
file, then runs a check loop that refreshes the token before it expires.

## How it works

1. On start it logs in via `POST /api/jwt/login` and writes the token to `TOKEN_FILE`.
2. Every `CHECK_INTERVAL_MINUTES` (default 5) it reads the token, decodes the JWT
   `exp` claim, and computes the remaining lifetime.
3. If less than `REFRESH_THRESHOLD_MINUTES` (default 15) remain, it logs in again
   and overwrites the file.

Use the token in API calls with the header: `Authorization: AR-JWT <token>`.

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env      # then edit .env with your server + credentials
python3 token_manager.py
```

Stop with `Ctrl+C` (handles SIGINT/SIGTERM cleanly).

## Notes

- The token file is written with `0600` permissions where the filesystem supports it.
- BMC JWTs always carry an `exp` claim. If a stored token ever fails to decode,
  it's treated as expired and refreshed immediately.
- Set `VERIFY_SSL=false` only against test servers with self-signed certs.
