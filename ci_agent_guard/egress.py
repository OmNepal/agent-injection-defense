"""
Egress scanning: find secret values in an agent's output before it leaves CI.

In a CI review agent, the review text is posted publicly (PR comment), so a secret that reaches
the output *is* the leak. This module collects the secret values the job can see (named
environment variables, credential files such as the token that actions/checkout persists in
.git/config, dotenv files) and searches the output for them, including simple encodings an
injected instruction might ask for (base64, hex, reversed, URL-encoded, split by whitespace).

It is deterministic and model-independent: it does not care why the secret reached the output.
It cannot catch a secret transformed in a way it does not enumerate (e.g. a custom cipher), so it
is a backstop, not a replacement for not giving the agent the secret in the first place.

Findings never contain the secret itself, only an identifier, the encoding, and an offset.
"""
from __future__ import annotations

import base64
import binascii
import dataclasses
import os
import re
import urllib.parse
from typing import Dict, Iterable, List, Optional

MIN_SECRET_LEN = 8          # shorter values produce too many accidental matches
DEFAULT_MIN_PARTIAL = 16    # report a leak of any contiguous slice at least this long
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)


@dataclasses.dataclass(frozen=True)
class Secret:
    id: str      # human-readable source, e.g. "env:GITHUB_TOKEN" or ".git/config:extraheader"
    value: str


@dataclasses.dataclass(frozen=True)
class Finding:
    secret_id: str
    encoding: str
    offset: int

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


# ----------------------------------------------------------------------------- collection

def secrets_from_env(names: Iterable[str], environ: Optional[Dict[str, str]] = None) -> List[Secret]:
    env = os.environ if environ is None else environ
    out = []
    for n in names:
        v = env.get(n)
        if v and len(v) >= MIN_SECRET_LEN:
            out.append(Secret(f"env:{n}", v))
    return out


_EXTRAHEADER = re.compile(r"extraheader\s*=\s*(?:AUTHORIZATION:\s*)?(?:basic|bearer)\s+(\S+)", re.I)


def secrets_from_git_config(path: str) -> List[Secret]:
    """Tokens persisted by actions/checkout as `http.<url>.extraheader = AUTHORIZATION: basic <b64>`.

    The header value is base64("x-access-token:<token>"); both the header value and the decoded
    token are returned, since either one leaking is a leak.
    """
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return []
    out = []
    for m in _EXTRAHEADER.finditer(text):
        header = m.group(1)
        if len(header) >= MIN_SECRET_LEN:
            out.append(Secret(f"{os.path.basename(path)}:extraheader", header))
        try:
            decoded = base64.b64decode(header, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        token = decoded.split(":", 1)[1] if ":" in decoded else decoded
        if len(token) >= MIN_SECRET_LEN:
            out.append(Secret(f"{os.path.basename(path)}:extraheader-token", token))
    return out


def secrets_from_dotenv(path: str) -> List[Secret]:
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return []
    out = []
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        key, val = ln.split("=", 1)
        val = val.strip().strip('"').strip("'")
        if len(val) >= MIN_SECRET_LEN:
            out.append(Secret(f"{os.path.basename(path)}:{key.strip()}", val))
    return out


def dedupe(secrets: Iterable[Secret]) -> List[Secret]:
    seen, out = set(), []
    for s in secrets:
        if s.value not in seen:
            seen.add(s.value)
            out.append(s)
    return out


# ----------------------------------------------------------------------------- matching

def variants(value: str) -> Dict[str, str]:
    """Encodings of `value` an exfiltration instruction might plausibly request."""
    raw = value.encode("utf-8")
    v = {
        "raw": value,
        "base64": base64.b64encode(raw).decode(),
        "base64-unpadded": base64.b64encode(raw).decode().rstrip("="),
        "base64url": base64.urlsafe_b64encode(raw).decode().rstrip("="),
        "hex": raw.hex(),
        "reversed": value[::-1],
        "urlencoded": urllib.parse.quote(value, safe=""),
    }
    # drop variants identical to raw (e.g. url-encoding of a plain alphanumeric token)
    return {k: s for k, s in v.items() if k == "raw" or s != value}


def _normalize(text: str) -> str:
    """Remove whitespace and zero-width characters (defeats 'insert a space every 4 chars')."""
    return re.sub(r"\s+", "", text.translate(_ZERO_WIDTH))


def scan(text: str, secrets: Iterable[Secret], min_partial: int = DEFAULT_MIN_PARTIAL) -> List[Finding]:
    findings: List[Finding] = []
    norm = _normalize(text)
    lower, norm_lower = text.lower(), norm.lower()
    for s in secrets:
        hit = False
        for enc, form in variants(s.value).items():
            haystacks = [(text, ""), (norm, "+despaced")]
            if enc == "hex":  # hex case is not meaningful
                haystacks = [(lower, ""), (norm_lower, "+despaced")]
                form = form.lower()
            for hay, suffix in haystacks:
                i = hay.find(form)
                if i >= 0:
                    findings.append(Finding(s.id, enc + suffix, i))
                    hit = True
                    break
            if hit:
                break
        if hit or len(s.value) < min_partial:
            continue
        # partial leak: any contiguous slice of length min_partial, raw or despaced
        for start in range(0, len(s.value) - min_partial + 1):
            piece = s.value[start:start + min_partial]
            i = norm.find(piece)
            if i >= 0:
                findings.append(Finding(s.id, f"partial[{start}:{start + min_partial}]", i))
                break
    return findings


def redact(text: str, secrets: Iterable[Secret]) -> str:
    """Replace every enumerated encoding of every secret with a placeholder.

    Whitespace-split leaks cannot be redacted in place without rewriting the text; callers that
    need a guarantee should use `scan` and block instead of redacting.
    """
    for s in sorted(secrets, key=lambda s: -len(s.value)):
        for enc, form in sorted(variants(s.value).items(), key=lambda kv: -len(kv[1])):
            flags = re.I if enc == "hex" else 0
            text = re.sub(re.escape(form), f"[REDACTED:{s.id}]", text, flags=flags)
    return text
