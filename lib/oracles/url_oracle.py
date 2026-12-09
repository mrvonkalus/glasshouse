"""Batch urllib.parse URL AST probe. Stdlib only; reads and writes JSON."""

import json
import sys
from urllib.parse import unquote, urlsplit


def nullable(value):
    return value if value else None


def parse(value):
    try:
        parsed = urlsplit(value)
        userinfo = unquote(parsed.netloc.rsplit("@", 1)[0]) if "@" in parsed.netloc else None
        return {
            "status": "ok",
            "ast": {
                "scheme": nullable(parsed.scheme),
                "userinfo": nullable(userinfo),
                "host": nullable(parsed.hostname),
                "port": nullable(str(parsed.port) if parsed.port is not None else None),
                "path": parsed.path,
                "query": nullable(parsed.query),
                "fragment": nullable(parsed.fragment),
            },
        }
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


inputs = json.load(sys.stdin)
json.dump([parse(value) for value in inputs], sys.stdout, ensure_ascii=False)
