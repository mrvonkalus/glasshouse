"""Batched optional Python YAML parsers for the differential harness.

Reads one JSON object on stdin and writes one JSON object on stdout. No code from
the document is executed; both libraries use safe loaders.
"""

import json
import math
import sys


def normalize(value, ancestors=None):
    if ancestors is None:
        ancestors = set()
    if value is None:
        return {"kind": "null"}
    if isinstance(value, bool):
        return {"kind": "boolean", "value": value}
    if isinstance(value, int):
        return {"kind": "integer", "value": str(value)}
    if isinstance(value, float):
        if math.isnan(value):
            text = ".nan"
        elif value == math.inf:
            text = ".inf"
        elif value == -math.inf:
            text = "-.inf"
        else:
            text = str(value)
        return {"kind": "float", "value": text}
    if isinstance(value, str):
        return {"kind": "string", "value": value}
    identity = id(value)
    if identity in ancestors:
        return {"kind": "error", "code": "cycle"}
    ancestors.add(identity)
    if isinstance(value, (list, tuple)):
        result = {"kind": "sequence", "items": [normalize(x, ancestors) for x in value]}
    elif isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            result = {"kind": "error", "code": "unsupported-key"}
        else:
            result = {"kind": "mapping", "entries": [
                [key, normalize(value[key], ancestors)] for key in sorted(value)
            ]}
    else:
        result = {"kind": "error", "code": "unsupported-value"}
    ancestors.remove(identity)
    return result


def run_parser(loader, documents):
    results = []
    for document in documents:
        try:
            results.append({"node": normalize(loader(document)), "error": None})
        except Exception as exc:
            results.append({"node": {"kind": "error", "code": "parse-error"},
                            "error": str(exc).splitlines()[0][:400]})
    return results


def main():
    documents = json.load(sys.stdin)["documents"]
    parsers = {}
    try:
        import yaml as pyyaml
        parsers["pyyaml"] = {"status": "available", "version": pyyaml.__version__,
                              "results": run_parser(pyyaml.safe_load, documents)}
    except ImportError as exc:
        parsers["pyyaml"] = {"status": "unavailable", "version": None,
                              "reason": str(exc), "results": None}
    try:
        from ruamel.yaml import YAML
        import ruamel.yaml as ruamel_yaml

        def load_ruamel(document):
            parser = YAML(typ="safe", pure=True)
            parser.version = (1, 2)
            parser.allow_duplicate_keys = False
            return parser.load(document)

        parsers["ruamel"] = {"status": "available", "version": ruamel_yaml.__version__,
                              "results": run_parser(load_ruamel, documents)}
    except ImportError as exc:
        parsers["ruamel"] = {"status": "unavailable", "version": None,
                              "reason": str(exc), "results": None}
    json.dump({"pythonVersion": sys.version.split()[0], "parsers": parsers}, sys.stdout,
              ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    main()
