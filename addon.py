import json
import os
import re
import time

from mitmproxy import http

# Only list hosts you are explicitly authorized to inspect.
ALLOWED_HOSTS = {"api.example.com"}

SENSITIVE_KEYS = re.compile(
    r"(?i)(authorization|cookie|password|passwd|secret|api[-*]?key|(^|[-*])token($|[-_]))"
)


def _is_allowed(flow: http.HTTPFlow) -> bool:
    return flow.request.pretty_host in ALLOWED_HOSTS


def _sanitize(value):
    if isinstance(value, dict):
        return {
            k: "[REDACTED]" if SENSITIVE_KEYS.search(str(k)) else _sanitize(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize(v) for v in value]
    return value


def _safe_pairs(pairs):
    return [
        [k, "[REDACTED]" if SENSITIVE_KEYS.search(k) else v] for k, v in pairs
    ]


def _body(message):
    raw = message.get_content(strict=False)  # decodes gzip/br
    ctype = message.headers.get("content-type")
    if not raw:
        return {"json": None, "size": 0, "content_type": ctype}
    try:
        data = _sanitize(json.loads(raw.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError):
        data = None
    return {"json": data, "size": len(raw), "content_type": ctype}


def _base_url(r: http.Request) -> str:
    return f"{r.scheme}://{r.pretty_host}{r.path.split('?')[0]}"


class ApiRecorder:
    def __init__(self) -> None:
        self.output_file = os.path.abspath("api-recording.jsonl")
        fd = os.open(self.output_file, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(fd)

    def request(self, flow: http.HTTPFlow) -> None:
        if not _is_allowed(flow):
            return
        r = flow.request
        self._append({
            "id": flow.id, "ts": time.time(), "event": "request",
            "method": r.method, "url": _base_url(r),
            "query": _safe_pairs(r.query.items(multi=True)),
            "headers": _safe_pairs(r.headers.items(multi=True)),
            "body": _body(r),
        })

    def response(self, flow: http.HTTPFlow) -> None:
        if not _is_allowed(flow):
            return
        r, resp = flow.request, flow.response
        self._append({
            "id": flow.id, "ts": time.time(), "event": "response",
            "method": r.method, "url": _base_url(r),
            "status": resp.status_code,
            "headers": _safe_pairs(resp.headers.items(multi=True)),
            "body": _body(resp),
        })

    def _append(self, record: dict) -> None:
        with open(self.output_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


addons = [ApiRecorder()]
