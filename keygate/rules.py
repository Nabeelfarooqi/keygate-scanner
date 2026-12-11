"""Offline byte-pattern checks returning only 1-based line numbers and rule names.

Matches visible single-line literals in ASCII-compatible blobs and BOM-marked
UTF-16. Provider prefixes and private-key headers are indicators. A legacy JWT
finding means its decoded payload declares the service role; nothing here
authenticates the token, checks a provider, or infers current privileges.
"""
import base64
import codecs
import json
import re


# These are review patterns, not provider field-length specifications. Capping
# token lengths keeps work and decoder allocations bounded for malformed blobs.
def _token(prefix, alphabet):
    return re.compile(rb"(?<![A-Za-z0-9_])" + prefix + b"[" + alphabet +
                      rb"]{20,256}(?![" + alphabet + b"])")


_ALNUM = b"A-Za-z0-9"
_URLSAFE = b"A-Za-z0-9_-"
_PATTERNS = (
    ("stripe-secret", _token(rb"sk_(?:live|test)_", _ALNUM)),
    ("stripe-restricted", _token(rb"rk_(?:live|test)_", _ALNUM)),
    ("stripe-webhook", _token(b"whsec_", _ALNUM)),
    ("supabase-secret", _token(b"sb_secret_", _URLSAFE)),
    ("private-key", re.compile(rb"-{5}BEGIN (?:RSA |DSA |EC |ENCRYPTED |OPENSSH )?PRIVATE KEY-{5}")),
)
_PREFIXES = (b"sk_", b"rk_", b"whsec_", b"sb_secret_", b"-----BEGIN ", b"eyJ")
_LINE_END = re.compile(rb"\r\n|[\r\n]")
# Compact JWTs have three unpadded base64url segments. A JSON object header
# starting {" encodes with eyJ. This is the serialization used by legacy keys.
_JWT = re.compile(
    rb"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{1,1021})\."
    rb"([A-Za-z0-9_-]{2,8192})\.([A-Za-z0-9_-]{2,2048})(?![A-Za-z0-9_-])"
)


def _decode_segment(segment):
    padding = b"=" * (-len(segment) % 4)
    decoded = base64.b64decode(segment + padding, altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(decoded).rstrip(b"=") != segment:
        raise ValueError("Invalid base64url.")
    return decoded


def _declares_service_role(match):
    try:
        header = json.loads(_decode_segment(match[1]).decode("utf-8"))
        payload = json.loads(_decode_segment(match[2]).decode("utf-8"))
        _decode_segment(match[3])
    except (ValueError, RecursionError):
        return False
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return False
    algorithm = header.get("alg")
    return (isinstance(algorithm, str) and bool(algorithm.strip()) and
            algorithm.lower() != "none" and payload.get("role") == "service_role")


def _line_ranges(data):
    start = 0
    for end in _LINE_END.finditer(data):
        yield start, end.start()
        start = end.end()
    if start < len(data):
        yield start, len(data)


def scan_blob(data: bytes):
    """Yield (line number, rule ID) once per rule per line, in source order."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        data = data.decode("utf-16", errors="replace").encode("utf-8")
    if not any(prefix in data for prefix in _PREFIXES):
        return
    for line, (start, end) in enumerate(_line_ranges(data), 1):
        if end - start < 20:
            continue
        for rule, pattern in _PATTERNS:
            if pattern.search(data, start, end):
                yield line, rule
        if any(_declares_service_role(hit) for hit in _JWT.finditer(data, start, end)):
            yield line, "supabase-service-role-jwt"
