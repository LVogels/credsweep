"""Tests for credsweep. Every secret here is fake.

Vendor-format tokens are assembled from pieces so that no complete token-shaped
string sits in the source (keeps repo secret scanners quiet).
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import credsweep as cs  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
SCRIPT = ROOT / "credsweep.py"

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # AWS documented example
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"  # AWS documented example
GH_TOKEN = "ghp_" + "FAKE0123456789abcdefFAKEghijklmnopqr"
FAKE62 = "FAKEa1b2c3d4e5f6g7h8i9j0kLmNoPqRsTuVwXyZ" + "FAKEq9w8e7r6t5y4u3i2o1"


def ids(text: str, path: str = "file.txt") -> List[str]:
    return [f.rule_id for f in cs.scan_text(text, path)]


def values(text: str, path: str = "file.txt") -> List[str]:
    return [f.secret for f in cs.scan_text(text, path)]


# --------------------------------------------------------------------------- #
# Per-rule: one true positive, one placeholder/negative that must NOT match
# (rule_id, filename, positive line, expected secret, negative line)
# --------------------------------------------------------------------------- #

RULE_CASES = [
    ("aws-access-key", "x.ini", "key_id = " + AWS_KEY, AWS_KEY, "key_id = AKIAXXXXXXXXXXXXXXXX"),
    (
        "aws-secret-key",
        "credentials",
        "aws_secret_access_key = " + AWS_SECRET,
        AWS_SECRET,
        "aws_secret_access_key = ****************************************",
    ),
    (
        "aws-secret-near-key",
        "deploy.sh",
        "# aws prod\nexport S=" + "Zq8Lr2Vx9Tk4Mw7Pn3Bc6Hd1Fg5Js0Ya2Ue8RoAA",
        "Zq8Lr2Vx9Tk4Mw7Pn3Bc6Hd1Fg5Js0Ya2Ue8RoAA",
        "# aws commit\nref 3f786850e387550fdab836ed7e6dc881de23001b",
    ),
    ("github-token", "x.txt", "token " + GH_TOKEN, GH_TOKEN, "token ghp_" + "x" * 36),
    (
        "github-pat",
        "x.txt",
        "github_pat_" + FAKE62 + "Zz9Yy8Xx7Ww6Vv5Uu4",
        "github_pat_" + FAKE62 + "Zz9Yy8Xx7Ww6Vv5Uu4",
        "github_pat_" + "x" * 70,
    ),
    (
        "gitlab-pat",
        "x.txt",
        "glpat-" + "FAKEa1B2c3D4e5F6g7H8",
        "glpat-" + "FAKEa1B2c3D4e5F6g7H8",
        "glpat-" + "X" * 20,
    ),
    (
        "slack-token",
        "x.txt",
        "xoxb-" + "1234567890-9876543210-FAKEa1B2c3D4e5F6",
        "xoxb-" + "1234567890-9876543210-FAKEa1B2c3D4e5F6",
        "xoxb-" + "XXXXXXXXXXXX",
    ),
    (
        "slack-webhook",
        "x.txt",
        "url: https://hooks.slack.com/services/" + "T0FAKE01/B0FAKE02/FakeFakeHook123",
        "https://hooks.slack.com/services/T0FAKE01/B0FAKE02/FakeFakeHook123",
        "url: https://hooks.slack.com/services/",
    ),
    (
        "discord-bot-token",
        "bot.cfg",
        "discord_token: "
        + "MTAxFAKEaXRzQm90VG9rZW4x"
        + ".GhFaKe."
        + "FAKEsIgNaTuReAbCdEfGhIjKlMnOp1",
        "MTAxFAKEaXRzQm90VG9rZW4x.GhFaKe.FAKEsIgNaTuReAbCdEfGhIjKlMnOp1",
        "version: MTAxFAKEaXRzQm90VG9rZW4x.GhFaKe.FAKEsIgNaTuReAbCdEfGhIjKlMnOp1",
    ),
    (
        "discord-webhook",
        "x.txt",
        "https://discord.com/api/webhooks/123456789012345678/"
        + "FAKE"
        + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5oQ7sU9wY1aB3dE5gH7jK9mN1pQ3",
        "https://discord.com/api/webhooks/123456789012345678/FAKEaB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5oQ7sU9wY1aB3dE5gH7jK9mN1pQ3",
        "https://discord.com/api/webhooks/123/short",
    ),
    (
        "stripe-secret",
        "x.txt",
        "stripe = " + "sk_" + "live_" + "FAKEa1B2c3D4e5F6g7H8i9J0",
        "sk_" + "live_" + "FAKEa1B2c3D4e5F6g7H8i9J0",
        "stripe = sk_" + "live_" + "x" * 24,
    ),
    (
        "google-api-key",
        "x.txt",
        "key=" + "AIza" + "SyFAKE-a1B2c3D4e5F6g7H8i9J0k1L2m3N4",
        "AIzaSyFAKE-a1B2c3D4e5F6g7H8i9J0k1L2m3N4",
        "key=AIza" + "X" * 35,
    ),
    (
        "gcp-service-account",
        "sa.json",
        '"private_key_id": "' + "0f1e2d3c4b5a69788796a5b4c3d2e1f0abcdef12" + '",',
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0abcdef12",
        '"private_key_id": "' + "0" * 40 + '",',
    ),
    (
        "openai-key",
        "x.txt",
        "sk-proj-" + "FAKEa1B2c3D4e5F6g7H8" + "T3Blbk" + "FJ" + "FAKEz9Y8x7W6v5U4t3S2",
        "sk-proj-" + "FAKEa1B2c3D4e5F6g7H8" + "T3Blbk" + "FJ" + "FAKEz9Y8x7W6v5U4t3S2",
        "sk-proj-" + "x" * 20 + "T3Blbk" + "FJ" + "x" * 20,
    ),
    (
        "anthropic-key",
        "x.txt",
        "sk-ant-" + "api03-" + FAKE62 + "FAKEa1B2c3D4e5F6g7H8i9J0",
        "sk-ant-api03-" + FAKE62 + "FAKEa1B2c3D4e5F6g7H8i9J0",
        "sk-ant-api03-" + "x" * 90,
    ),
    (
        "sendgrid-key",
        "x.txt",
        "SG." + "FAKEa1B2c3D4e5F6g7H8i9" + "." + "FAKEz9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5K4j3I2h1G",
        "SG." + "FAKEa1B2c3D4e5F6g7H8i9" + "." + "FAKEz9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5K4j3I2h1G",
        "SG." + "x" * 22 + "." + "x" * 43,
    ),
    (
        "npm-token",
        "x.txt",
        "npm_" + "FAKEa1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
        "npm_FAKEa1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
        "npm_" + "0" * 36,
    ),
    (
        "npmrc-auth",
        ".npmrc",
        "//registry.npmjs.org/:_authToken=Fk9Qw2Lp7Zx3Vb8N",
        "Fk9Qw2Lp7Zx3Vb8N",
        "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
    ),
    (
        "jwt",
        "x.txt",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignatureAbCdEf123",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignatureAbCdEf123",
        "eyJ...eyJ...",
    ),
    (
        "connection-string",
        "x.yml",
        "url: mongodb+srv://svc:Fk9Qw2Lp7@cluster0.internal/db",
        "Fk9Qw2Lp7",
        "url: postgres://user:password@localhost/db",
    ),
    (
        "url-credentials",
        ".git-credentials",
        "https://bob:FakeT0ken9@git.internal",
        "FakeT0ken9",
        "https://user:<token>@git.internal",
    ),
    (
        "basic-auth-header",
        "x.txt",
        "Authorization: Basic " + base64.b64encode(b"admin:FakePass9").decode(),
        base64.b64encode(b"admin:FakePass9").decode(),
        "Authorization: Basic xxxxxxxxxxxxxxxx",
    ),
    (
        "bearer-token",
        "x.txt",
        "-H 'Authorization: Bearer FakeBearer9a8b7c6d5e4f'",
        "FakeBearer9a8b7c6d5e4f",
        "-H 'Authorization: Bearer <YOUR_TOKEN_HERE_PLEASE>'",
    ),
    (
        "mysql-cli-password",
        ".bash_history",
        "mysql -u root -pFk9Qw2Lp db",
        "Fk9Qw2Lp",
        "mysql -u root -p$MYSQL_PWD db",
    ),
    (
        "sshpass",
        ".bash_history",
        "sshpass -p 'Fk9 Qw2Lp' ssh h",
        "Fk9 Qw2Lp",
        "sshpass -p ${PASS} ssh h",
    ),
    (
        "curl-basic-auth",
        ".zsh_history",
        "curl -u admin:Fk9Qw2Lp http://h",
        "Fk9Qw2Lp",
        "curl -u admin:$PASS http://h",
    ),
    (
        "smb-user-password",
        ".bash_history",
        "smbclient //h/c -U bob%Fk9Qw2Lp",
        "Fk9Qw2Lp",
        "smbclient //h/c -U bob%$SMBPASS",
    ),
    (
        "sudo-stdin-password",
        ".bash_history",
        "echo 'Fk9Qw2Lp!' | sudo -S apt update",
        "Fk9Qw2Lp!",
        "echo $PW | sudo -S apt update",
    ),
    (
        "sql-identified-by",
        ".mysql_history",
        "CREATE USER 'app'@'%' IDENTIFIED BY 'Fk9Qw2Lp';",
        "Fk9Qw2Lp",
        "CREATE USER 'app'@'%' IDENTIFIED BY 'changeme';",
    ),
    (
        "sql-password-literal",
        ".psql_history",
        "ALTER ROLE app WITH PASSWORD 'Fk9Qw2Lp';",
        "Fk9Qw2Lp",
        "ALTER ROLE app WITH PASSWORD 'xxxxxxxx';",
    ),
    (
        "cli-password-flag",
        ".bash_history",
        "mongosh --host h --password Fk9Qw2Lp",
        "Fk9Qw2Lp",
        "mongosh --host h --password <password>",
    ),
    (
        "docker-auth",
        "config.json",
        '"auth": "' + base64.b64encode(b"bob:FakeDockerPw9").decode() + '"',
        base64.b64encode(b"bob:FakeDockerPw9").decode(),
        '"auth": "AAAAAAAAAAAAAAAA"',
    ),
    (
        "netrc-password",
        ".netrc",
        "machine h login bob password Fk9Qw2Lp",
        "Fk9Qw2Lp",
        "machine h login bob password changeme",
    ),
    (
        "pgpass-entry",
        ".pgpass",
        "db.internal:5432:app:app:Fk9Qw2Lp",
        "Fk9Qw2Lp",
        "# host:port:db:user:pw",
    ),
    (
        "unix-password-hash",
        "shadow",
        "bob:$6$FakeSalt$FakeHashAbCdEfGhIjKlMnOp:19000:0:99999:7:::",
        "$6$FakeSalt$FakeHashAbCdEfGhIjKlMnOp",
        "bob:!:19000:0:99999:7:::",
    ),
    (
        "php-define-secret",
        "wp-config.php",
        "define( 'DB_PASSWORD', 'Fk9Qw2Lp!x' );",
        "Fk9Qw2Lp!x",
        "define( 'AUTH_KEY', 'put your unique phrase here' );",
    ),
    (
        "xml-secret",
        "app.xml",
        "<password>Fk9Qw2Lp!x</password>",
        "Fk9Qw2Lp!x",
        "<password>${DB_PASS}</password>",
    ),
    ("generic-secret", ".env", "DB_PASSWORD=Fk9#qL2vX7pZ", "Fk9#qL2vX7pZ", "DB_PASSWORD=changeme"),
]


@pytest.mark.parametrize(
    "rule_id,fname,positive,secret,negative", RULE_CASES, ids=[c[0] for c in RULE_CASES]
)
def test_rule_true_positive(
    rule_id: str, fname: str, positive: str, secret: str, negative: str
) -> None:
    found = [(f.rule_id, f.secret) for f in cs.scan_text(positive, fname)]
    assert (rule_id, secret) in found


@pytest.mark.parametrize(
    "rule_id,fname,positive,secret,negative", RULE_CASES, ids=[c[0] for c in RULE_CASES]
)
def test_rule_placeholder_not_matched(
    rule_id: str, fname: str, positive: str, secret: str, negative: str
) -> None:
    assert rule_id not in ids(negative, fname)


def test_every_rule_has_a_case() -> None:
    tested = {c[0] for c in RULE_CASES}
    content_rules = {r.id for r in cs.RULES if r.kind == "secret"}
    assert content_rules - tested == set()


# --------------------------------------------------------------------------- #
# Generic rule behaviour
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "line",
    [
        "password=changeme",
        "API_KEY=your_api_key",
        "token: ${GITHUB_TOKEN}",
        "secret = '<secret>'",
        "password: '********'",
        "PASSWORD=example123",
        "password: xxxxxxxx",
        "token_ttl: 360000000",
        "password: /run/secrets/db",
        "api_key: !vault |",
        '"input_token": "NextToken"',
        '"output_token": "Distribution.NextMarker"',
        '"secret": "arn:aws:secretsmanager:us-west-2:123456789012:secret:MyTestSecret-a1b2c3"',
        '"pattern": "^[a-zA-Z0-9-]{1,64}$" token: "^[A-Z]+$"',
        '"nextToken": "A dynamic token returned by a previous call to this operation."',
        "spwd = getspnam(name);",
        "--password=%s",
        "[--password PASSWORD]",
    ],
)
def test_generic_placeholders_are_ignored(line: str) -> None:
    assert ids(line, "app.yml") == []


@pytest.mark.parametrize(
    "line,value",
    [
        ("password=MyPassword123", "MyPassword123"),
        ('passphrase: "correct horse battery staple"', "correct horse battery staple"),
        (
            "ADMIN_TOKEN=8c1f6b2e-4d3a-4f8e-9b7c-2a1d0e9f8b7c",
            "8c1f6b2e-4d3a-4f8e-9b7c-2a1d0e9f8b7c",
        ),
    ],
)
def test_generic_real_looking_values_are_kept(line: str, value: str) -> None:
    assert values(line, "app.yml") == [value]


def test_generic_low_entropy_is_low_severity() -> None:
    [f] = cs.scan_text("SMTP_PASSWORD=summer2024", ".env")
    assert f.severity == "low"
    [f] = cs.scan_text("SMTP_PASSWORD=Fk9#qL2vX7pZ", ".env")
    assert f.severity == "med"


def test_entropy_threshold_is_tunable() -> None:
    [f] = cs.scan_text("SMTP_PASSWORD=Fk9#qL2vX7pZ", ".env", entropy_min=5.0)
    assert f.severity == "low"


def test_unquoted_values_in_code_are_ignored() -> None:
    code = "password = request.form['password']\ntoken = get_token()\nkey: Optional[str] = None\n"
    assert ids(code, "app.py") == []
    assert ids('password = "Fk9#qL2vX7pZ"', "app.py") == ["generic-secret"]


def test_specific_rule_wins_over_generic() -> None:
    assert ids("GITHUB_TOKEN=" + GH_TOKEN, ".env") == ["github-token"]
    assert ids("AWS_SECRET_ACCESS_KEY=" + AWS_SECRET, ".env") == ["aws-secret-key"]


def test_shannon_entropy() -> None:
    assert cs.shannon_entropy("") == 0.0
    assert cs.shannon_entropy("aaaa") == 0.0
    assert cs.shannon_entropy("abcd") == pytest.approx(2.0)


# --------------------------------------------------------------------------- #
# Private keys
# --------------------------------------------------------------------------- #


def _ssh_str(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def _fake_openssh(ktype: bytes, cipher: bytes = b"none") -> Tuple[str, str]:
    pub = _ssh_str(ktype) + _ssh_str(b"\x01" * 32)
    blob = (
        b"openssh-key-v1\x00" + _ssh_str(cipher) + _ssh_str(b"none") + _ssh_str(b"")
        + (1).to_bytes(4, "big") + _ssh_str(pub) + _ssh_str(b"FAKE-PRIVATE-SECTION-BODY")
    )  # fmt: skip
    body = base64.b64encode(blob).decode()
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    return (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n".format(
            "\n".join(lines)
        ),
        body,
    )


def test_private_key_rsa_fixture() -> None:
    res = cs.scan_file(str(FIXTURES / "home/alice/.ssh/id_rsa"), cs.Config())
    [f] = res.findings
    assert f.rule_id == "private-key"
    assert cs.finding_view(f)["value"] == "PRIVATE KEY (RSA, 2048-bit)"


def test_private_key_openssh_ed25519_and_encrypted() -> None:
    pem, body = _fake_openssh(b"ssh-ed25519")
    [f] = cs.scan_text(pem, "id_ed25519")
    assert f.label == "PRIVATE KEY (OPENSSH Ed25519, 256-bit)"
    assert f.severity == "high"
    pem, _ = _fake_openssh(b"ssh-ed25519", cipher=b"aes256-ctr")
    [f] = cs.scan_text(pem, "id_ed25519")
    assert "encrypted" in f.label and f.severity == "med"


def test_private_key_body_never_printed_even_raw() -> None:
    pem, body = _fake_openssh(b"ssh-ed25519")
    findings = cs.scan_text(pem, "id_ed25519")
    for raw in (False, True):
        dumped = json.dumps([cs.finding_view(f, raw=raw) for f in findings])
        assert body[:40] not in dumped and body[-40:] not in dumped


def test_private_key_inline_json() -> None:
    pem, body = _fake_openssh(b"ssh-ed25519")
    line = '{"private_key": "' + pem.replace("\n", "\\n") + '"}'
    findings = cs.scan_text(line, "sa.json")
    assert [f.rule_id for f in findings] == ["private-key"]
    view = cs.finding_view(findings[0], raw=True)
    assert body[10:50] not in json.dumps(view)


def test_garbage_key_does_not_crash() -> None:
    [f] = cs.scan_text(
        "-----BEGIN RSA PRIVATE KEY-----\n!!!notbase64\n-----END RSA PRIVATE KEY-----"
    )
    assert f.label == "PRIVATE KEY (RSA, ?-bit)"


def test_putty_key() -> None:
    ppk = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: fake\n"
    [f] = cs.scan_text(ppk, "k.ppk")
    assert f.label == "PUTTY KEY (ssh-ed25519)"


# --------------------------------------------------------------------------- #
# Masking
# --------------------------------------------------------------------------- #


def test_mask() -> None:
    assert cs.mask(GH_TOKEN) == "ghp_" + "*" * 32 + "qr"
    assert cs.mask("Fk9Qw2Lp!x") == "Fk9Q****!x"
    assert cs.mask("abcdefgh") == "[8 chars]"
    assert cs.mask("") == "[0 chars]"


def test_context_masks_every_secret_on_the_line() -> None:
    line = "key={} secret={}".format(AWS_KEY, "aws_secret_access_key=" + AWS_SECRET)
    findings = cs.scan_text(line, "x.env")
    assert len(findings) >= 2
    for f in findings:
        view = json.dumps(cs.finding_view(f))
        assert AWS_KEY not in view and AWS_SECRET not in view


def test_raw_view_shows_value() -> None:
    [f] = cs.scan_text("token " + GH_TOKEN)
    assert cs.finding_view(f, raw=True)["value"] == GH_TOKEN
    assert cs.finding_view(f)["value"] != GH_TOKEN


def test_sanitize_strips_terminal_escapes() -> None:
    [f] = cs.scan_text("\x1b[2J token " + GH_TOKEN)
    assert "\x1b" not in str(cs.finding_view(f)["context"])


# --------------------------------------------------------------------------- #
# File handling
# --------------------------------------------------------------------------- #


def test_binary_file_skipped() -> None:
    res = cs.scan_file(str(FIXTURES / "opt/app/binary.bin.dat"), cs.Config())
    assert res.status == "binary" and res.findings == []


def test_size_limit(tmp_path: Path) -> None:
    p = tmp_path / "big.env"
    p.write_text("DB_PASSWORD=Fk9#qL2vX7pZ\n" + "#" * 2048)
    assert cs.scan_file(str(p), cs.Config(max_bytes=1024)).status == "size"


def test_kdbx_flagged_by_existence() -> None:
    [f] = cs.scan_file(str(FIXTURES / "home/alice/passwords.kdbx"), cs.Config()).findings
    assert f.rule_id == "keepass-db" and f.line == 0


def test_vim_swap_is_scanned(tmp_path: Path) -> None:
    p = tmp_path / ".env.swp"
    p.write_bytes(b"b0VIM 9.0\x00\x00\x00DB_PASSWORD=Fk9#qL2vX7pZ\x00\x00")
    assert [f.rule_id for f in cs.scan_file(str(p), cs.Config()).findings] == ["generic-secret"]


def test_utf16_file(tmp_path: Path) -> None:
    p = tmp_path / "web.config"
    p.write_bytes('<add key="x" value="y"/>\n<password>Fk9Qw2Lp!x</password>\n'.encode("utf-16"))
    assert [f.rule_id for f in cs.scan_file(str(p), cs.Config()).findings] == ["xml-secret"]


def test_fifo_is_not_opened(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe.env"
    os.mkfifo(str(fifo))
    assert cs.scan_file(str(fifo), cs.Config()).status == "special"


def test_unreadable_file_counted(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read anything")
    p = tmp_path / "secret.env"
    p.write_text("DB_PASSWORD=Fk9#qL2vX7pZ\n")
    p.chmod(0)
    assert cs.scan_file(str(p), cs.Config()).status == "perm"


def test_walker_skips_noise_and_symlinks(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / ".env").write_text("DB_PASSWORD=Fk9#qL2vX7pZ\n")
    (tmp_path / "repo" / ".git" / "objects").mkdir(parents=True)
    (tmp_path / "repo" / ".git" / "objects" / "ab").write_text("x")
    (tmp_path / "repo" / ".git" / "config").write_text("x")
    (tmp_path / "real.env").write_text("x")
    (tmp_path / "loop").symlink_to(tmp_path)
    (tmp_path / "link.env").symlink_to(tmp_path / "real.env")
    files = sorted(
        os.path.relpath(p, tmp_path)
        for p in cs.iter_files([str(tmp_path)], cs.Config(), cs.Stats())
    )
    assert files == ["real.env", os.path.join("repo", ".git", "config")]
    followed = list(cs.iter_files([str(tmp_path)], cs.Config(follow_symlinks=True), cs.Stats()))
    assert len(followed) == len(set(followed))  # no infinite loop


def test_no_hidden_keeps_high_value_dotfiles(tmp_path: Path) -> None:
    (tmp_path / ".bash_history").write_text("x")
    (tmp_path / ".random").write_text("x")
    (tmp_path / ".aws").mkdir()
    (tmp_path / ".aws" / "credentials").write_text("x")
    (tmp_path / ".hiddendir").mkdir()
    (tmp_path / ".hiddendir" / "a.env").write_text("x")
    cfg = cs.Config(include_hidden=False)
    files = sorted(
        os.path.relpath(p, tmp_path) for p in cs.iter_files([str(tmp_path)], cfg, cs.Stats())
    )
    assert files == [os.path.join(".aws", "credentials"), ".bash_history"]


def test_exclude_glob(tmp_path: Path) -> None:
    (tmp_path / "a.env").write_text("x")
    (tmp_path / "b.log").write_text("x")
    cfg = cs.Config(excludes=("*.log",))
    files = [os.path.basename(p) for p in cs.iter_files([str(tmp_path)], cfg, cs.Stats())]
    assert files == ["a.env"]


# --------------------------------------------------------------------------- #
# End-to-end CLI on the fixture directory
# --------------------------------------------------------------------------- #

FIXTURE_SECRETS = [
    AWS_SECRET,
    GH_TOKEN,
    "FakeR00tPw!",
    "Fake-Ssh-Pass9",
    "FakeAdm1nPass",
    "FakeGitT0ken42",
    "Fk9#qL2vX7pZ",
    "FakePgPass77",
    "FakeWpDbPass!23",
    "summer2024",
    "Fk_tok_9Qw2Lp7Zx3Vb",
]


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(FIXTURES), *args],
        capture_output=True,
        text=True,
        check=True,
    )


@pytest.mark.parametrize("fmt", ["table", "json", "md"])
def test_no_fixture_secret_in_masked_output(fmt: str) -> None:
    proc = run_cli("-o", fmt)
    out = proc.stdout + proc.stderr
    for secret in FIXTURE_SECRETS + [AWS_KEY]:
        assert secret not in out, "{} leaked in {} output".format(secret, fmt)
    assert "\x1b[" not in proc.stdout  # no colors when not a TTY


def test_raw_prints_secrets_and_warning() -> None:
    proc = run_cli("--raw", "-o", "json")
    assert "UNMASKED" in proc.stderr
    assert GH_TOKEN in proc.stdout


def test_json_output_shape() -> None:
    views = json.loads(run_cli("-o", "json", "-q").stdout)
    keys = ["severity", "rule_id", "rule", "path", "line", "value", "context", "entropy", "masked"]
    assert views and all(list(v) == keys for v in views)
    sev = [cs.SEV_RANK[v["severity"]] for v in views]
    assert sev == sorted(sev, reverse=True)
    found = {v["rule_id"] for v in views}
    assert {
        "aws-access-key",
        "aws-secret-key",
        "private-key",
        "keepass-db",
        "github-token",
    } <= found


def test_min_severity_filter() -> None:
    views = json.loads(run_cli("-o", "json", "-q", "--min-severity", "high").stdout)
    assert views and all(v["severity"] == "high" for v in views)


def test_quiet_has_no_summary() -> None:
    proc = run_cli("-q")
    assert "Scanned" not in proc.stdout + proc.stderr
    assert "Scanned" in run_cli().stdout


@pytest.mark.parametrize("width", [40, 60, 120])
def test_banner_is_ascii_and_fits(width: int) -> None:
    banner = cs.render_banner(color=False, width=width)
    assert banner.isascii() and "\x1b[" not in banner
    assert all(len(line) <= width for line in banner.splitlines())
    assert cs.__version__ in banner


def test_banner_warns_in_raw_mode() -> None:
    assert "NOT masked" in cs.render_banner(color=False, width=120, raw=True)


def test_no_banner_when_not_a_tty() -> None:
    proc = run_cli()
    assert "|_|" not in proc.stdout + proc.stderr
    assert "scanning:" in proc.stderr
