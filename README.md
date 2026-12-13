# mitm-api-recorder

mitmproxy addon that records allowlisted API traffic to JSONL with sensitive headers, query params and JSON fields redacted.

## Usage

```sh
mitmdump -s addon.py --listen-port 8082
```

1. Add the hosts you are allowed to inspect to `ALLOWED_HOSTS` in `addon.py`.
2. Point your browser's HTTP/HTTPS proxy to `127.0.0.1:8082`.
3. Visit <http://mitm.it> and install the mitmproxy CA certificate.
4. Records are appended to `api-recording.jsonl` in the working directory.

## What gets redacted

Header values, query parameters and JSON fields whose names match
authorization, cookie, password, secret, API key or token.
Non-JSON bodies are not stored, only their size and content type.

## Cleanup

Reset your browser proxy settings and remove the mitmproxy CA certificate
when you are done. Delete `api-recording.jsonl` if you no longer need it.

## Disclaimer

Use only on your own traffic or systems you have explicit permission to test.
