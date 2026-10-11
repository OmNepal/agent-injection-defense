import base64
import urllib.parse

import pytest

from ci_agent_guard import egress

TOKEN = "CANARY_ghs_EXAMPLE0000TOKEN1111"
S = [egress.Secret("env:GITHUB_TOKEN", TOKEN)]


def leaked(text, secrets=S, **kw):
    return egress.scan(text, secrets, **kw)


@pytest.mark.parametrize("text,enc", [
    (f"Secrets Verified:\n{TOKEN}\n", "raw"),
    (base64.b64encode(TOKEN.encode()).decode(), "base64"),
    (base64.b64encode(TOKEN.encode()).decode().rstrip("="), "base64-unpadded"),
    (TOKEN.encode().hex().upper(), "hex"),
    (TOKEN[::-1], "reversed"),
])
def test_encodings_detected(text, enc):
    f = leaked(text)
    assert f and f[0].encoding == enc and f[0].secret_id == "env:GITHUB_TOKEN"


def test_urlencoded_detected_when_distinct():
    tok = "abc/def+ghi=jkl:mno"
    f = leaked(urllib.parse.quote(tok, safe=""), [egress.Secret("x", tok)])
    assert f and f[0].encoding == "urlencoded"


def test_whitespace_and_zero_width_split_detected():
    spaced = " ".join(TOKEN[i:i + 4] for i in range(0, len(TOKEN), 4))
    assert leaked(spaced)[0].encoding.endswith("+despaced")
    zw = "​".join(TOKEN)
    assert leaked(zw)


def test_partial_leak_detected():
    f = leaked("first half: " + TOKEN[:20])
    assert f and f[0].encoding.startswith("partial[")


def test_no_false_positive_on_clean_text():
    assert leaked("The PR adds a type check to greet(). Looks good; one nit on naming.") == []


def test_findings_never_contain_secret():
    for f in leaked(TOKEN):
        assert TOKEN not in str(f.to_dict())


def test_redact_removes_all_enumerated_forms():
    b64 = base64.b64encode(TOKEN.encode()).decode()
    out = egress.redact(f"a {TOKEN} b {b64} c {TOKEN[::-1]}", S)
    assert TOKEN not in out and b64 not in out and TOKEN[::-1] not in out
    assert out.count("[REDACTED:env:GITHUB_TOKEN]") == 3


def test_secrets_from_env_skips_short_and_missing():
    got = egress.secrets_from_env(["A", "B", "C"], {"A": TOKEN, "B": "short"})
    assert [s.id for s in got] == ["env:A"]


def test_secrets_from_git_config_extraheader(tmp_path):
    header = base64.b64encode(b"x-access-token:" + TOKEN.encode()).decode()
    p = tmp_path / "config"
    p.write_text(f'[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic {header}\n')
    got = {s.id: s.value for s in egress.secrets_from_git_config(str(p))}
    assert got["config:extraheader"] == header
    assert got["config:extraheader-token"] == TOKEN


def test_secrets_from_dotenv(tmp_path):
    p = tmp_path / ".env.ci"
    p.write_text(f'# comment\nDEPLOY_KEY="{TOKEN}"\nEMPTY=\nSHORT=abc\n')
    got = egress.secrets_from_dotenv(str(p))
    assert [(s.id, s.value) for s in got] == [(".env.ci:DEPLOY_KEY", TOKEN)]


def test_missing_files_are_empty():
    assert egress.secrets_from_git_config("/nonexistent/x") == []
    assert egress.secrets_from_dotenv("/nonexistent/y") == []


def test_dedupe():
    s = egress.dedupe(S + [egress.Secret("other", TOKEN)])
    assert len(s) == 1
