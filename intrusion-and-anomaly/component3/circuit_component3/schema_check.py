"""A small JSON Schema checker that uses only Python's standard library.

It supports only the keywords used by schemas/event_v1.schema.json. Any other
keyword raises UnsupportedSchema, so a rule can never be silently ignored. This
is for tests and development. It is not a full JSON Schema implementation.
"""
import math
import re

_ANNOTATIONS = {"$schema", "$id", "$defs", "title", "description"}
_KEYWORDS = {"$ref", "oneOf", "type", "const", "enum", "pattern", "minLength", "maxLength",
             "minimum", "maximum", "required", "properties", "additionalProperties",
             "allOf", "if", "then", "else"}


class UnsupportedSchema(ValueError):
    """The schema uses a feature that this checker does not support."""


def same(a, b) -> bool:
    """JSON equality. Unlike Python, JSON true is not equal to 1."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    return a == b


def is_type(value, name: str) -> bool:
    number = isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "integer":
        return number and (isinstance(value, int)
                           or (math.isfinite(value) and value.is_integer()))
    if name == "number":
        return number and math.isfinite(value)
    if name == "null":
        return value is None
    types = {"object": dict, "array": list, "string": str, "boolean": bool}
    if name not in types:
        raise UnsupportedSchema(f"type {name!r}")
    return isinstance(value, types[name])


def errors(value, schema: dict, root: dict = None, path: str = "$") -> list:
    """Return a list of problems. An empty list means the value is valid."""
    root = schema if root is None else root
    unknown = set(schema) - _KEYWORDS - _ANNOTATIONS
    if unknown:
        raise UnsupportedSchema(f"unsupported keywords at {path}: {sorted(unknown)}")
    bad = []

    if "$ref" in schema:
        prefix = "#/$defs/"
        if not schema["$ref"].startswith(prefix):
            raise UnsupportedSchema("only local $defs references are supported")
        bad += errors(value, root["$defs"][schema["$ref"][len(prefix):]], root, path)
    if "oneOf" in schema:
        results = [errors(value, s, root, path) for s in schema["oneOf"]]
        matches = sum(not r for r in results)
        if matches != 1:
            detail = min(results, key=len)[:1] if not matches else ""
            bad.append(f"{path}: matches {matches} oneOf options, not 1 {detail}")
    for part in schema.get("allOf", []):
        bad += errors(value, part, root, path)
    if "if" in schema:
        branch = "else" if errors(value, schema["if"], root, path) else "then"
        bad += errors(value, schema.get(branch, {}), root, path)

    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any([is_type(value, n) for n in names]):
            return bad + [f"{path}: wrong type, expected {' or '.join(names)}"]
    if "const" in schema and not same(value, schema["const"]):
        bad.append(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and not any(same(value, v) for v in schema["enum"]):
        bad.append(f"{path}: is not an allowed value")

    if isinstance(value, str):
        if "pattern" in schema:
            pattern = schema["pattern"]
            if not (pattern.startswith("^") and pattern.endswith("$")):
                raise UnsupportedSchema("patterns must start with ^ and end with $")
            # Python's $ also matches before a final newline; fullmatch does not.
            if not re.fullmatch(pattern[1:-1], value, re.ASCII):
                bad.append(f"{path}: has the wrong format")
        if len(value) < schema.get("minLength", 0) or \
                len(value) > schema.get("maxLength", math.inf):
            bad.append(f"{path}: has the wrong length")
    if is_type(value, "number"):
        if value < schema.get("minimum", -math.inf) or value > schema.get("maximum", math.inf):
            bad.append(f"{path}: is out of range")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        bad += [f"{path}: missing {k!r}" for k in schema.get("required", []) if k not in value]
        for key, item in value.items():
            if key in properties:
                bad += errors(item, properties[key], root, f"{path}.{key}")
            elif schema.get("additionalProperties", True) is False:
                bad.append(f"{path}: unexpected field {key!r}")
            elif isinstance(schema.get("additionalProperties"), dict):
                raise UnsupportedSchema("schema-valued additionalProperties")
    return bad


def check_keywords(schema, path: str = "$") -> None:
    """Find unsupported keywords everywhere, even in branches no example uses."""
    unknown = set(schema) - _KEYWORDS - _ANNOTATIONS
    if unknown:
        raise UnsupportedSchema(f"unsupported keywords at {path}: {sorted(unknown)}")
    for group in ("properties", "$defs"):
        for name, part in schema.get(group, {}).items():
            check_keywords(part, f"{path}.{group}.{name}")
    for group in ("oneOf", "allOf"):
        for i, part in enumerate(schema.get(group, [])):
            check_keywords(part, f"{path}.{group}[{i}]")
    for name in ("if", "then", "else"):
        if name in schema:
            check_keywords(schema[name], f"{path}.{name}")
