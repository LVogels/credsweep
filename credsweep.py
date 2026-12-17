#!/usr/bin/env python3
"""credsweep - local credential hunter for Linux.

Searches a filesystem for passwords, API keys, tokens and private keys left in
config files, shell history, .env files and backups, and masks every secret in
its output so results can be screenshotted or pasted into a report safely.

Single file, Python 3.8+ standard library only. No network calls.

Only run credsweep on systems you own or are explicitly authorized to test.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import contextlib
import fnmatch
import json
import math
import os
import re
import shutil
import stat
import sys
import textwrap
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple

__version__ = "0.1.0"

ETHICS = "Only run credsweep on systems you own or are explicitly authorized to test."

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

SEVERITIES = ("low", "med", "high")
SEV_RANK = {"low": 0, "med": 1, "high": 2}

DEFAULT_PATHS = ("/home", "/root", "/etc", "/opt", "/var/www", "/srv", "/tmp")
DEFAULT_ENTROPY = 3.5
DEFAULT_MAX_SIZE_MB = 5.0
BINARY_SNIFF_BYTES = 8192
MAX_STARS = 32
CONTEXT_WIDTH = 120
MAX_KEY_LINES = 400
CONTEXT_WINDOW = 3  # lines either side for context_keywords

SKIP_ABS_DIRS = ("/proc", "/sys", "/dev", "/run")
SKIP_DIR_NAMES = frozenset(
    {
        "node_modules",
        "__pycache__",
        "venv",
        ".venv",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "site-packages",  # installed libraries: full of documented example keys
        "dist-packages",
    }
)
# Hidden directories that are always entered, even with --no-hidden.
HIGH_VALUE_DIRS = frozenset({".aws", ".azure", ".config", ".docker", ".kube", ".ssh", ".gnupg"})

SKIP_EXTENSIONS = frozenset("""
    .png .jpg .jpeg .gif .bmp .ico .webp .tif .tiff .psd .svgz .mp3 .mp4 .m4a .avi .mkv .mov
    .wav .flac .ogg .webm .zip .gz .tgz .bz2 .xz .zst .7z .rar .tar .jar .war .whl .egg .so .o
    .a .dll .exe .bin .pyc .pyo .class .wasm .woff .woff2 .ttf .otf .eot .iso .img .qcow2 .vmdk
    .vdi .deb .rpm .apk .pdf .sqlite .sqlite3 .db
    """.split())

HISTORY_FILES = frozenset(
    {
        ".bash_history",
        ".zsh_history",
        ".sh_history",
        ".history",
        ".python_history",
        ".mysql_history",
        ".psql_history",
        ".sqlite_history",
        ".rediscli_history",
        ".node_repl_history",
    }
)

HIGH_VALUE_GLOBS = (
    ".env", ".env.*", "*.env",
    "*.conf", "*.cnf", "*.ini", "*.yaml", "*.yml", "*.json", "*.xml", "*.properties", "*.toml",
    "*.tfvars", "*.tfstate",
    "wp-config.php", "config.php", "settings.py", "database.yml", "appsettings*.json", "web.config",
    "credentials", ".git-credentials", ".netrc", "_netrc", ".pgpass", ".my.cnf",
    ".npmrc", ".pypirc",
    ".htpasswd", "shadow", "shadow-", "gshadow",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.pem", "*.key", "*.ppk", "*.kdbx",
    "*.bak", "*.old", "*.orig", "*.swp", "*.swo", "*~", "*.save",
)  # fmt: skip
HIGH_VALUE_PATH_PARTS = ("/.aws/", "/.azure/", "/.config/gcloud/", "/.docker/", "/.kube/", "/.ssh/")

# Files where an unquoted value after `password =` is code, not a literal.
CODE_EXTENSIONS = frozenset("""
    .py .pyi .js .mjs .cjs .ts .tsx .jsx .vue .php .rb .go .java .kt .kts .scala .groovy .cs .rs .c
    .h .cc .cpp .hpp .swift .lua .pl .pm .dart
    """.split())

VIM_SWAP_EXTENSIONS = (".swp", ".swo", ".swn")

# --------------------------------------------------------------------------- #
# Data types
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Rule:
    """A content detection rule. The secret is the `s` named group (or the whole match)."""

    id: str
    name: str
    regex: re.Pattern
    severity: str
    entropy_min: Optional[float] = None
    context_keywords: Tuple[str, ...] = ()  # lowercase; one must appear within CONTEXT_WINDOW lines
    prefilter: Tuple[str, ...] = ()  # lowercase substrings; regex runs only if one is in the line
    file_globs: Tuple[str, ...] = ()  # restrict the rule to these basenames
    generic: bool = False  # keyword=value style: strict placeholder filter, entropy-tiered severity
    strict: bool = False  # apply the strict (word-list) placeholder filter
    kind: str = "secret"  # "secret" | "private_key" | "putty_key"


@dataclass(frozen=True)
class FileRule:
    """Flags a file by name only; its contents are never read."""

    id: str
    name: str
    severity: str
    globs: Tuple[str, ...]
    path_contains: Optional[str] = None


@dataclass
class Finding:
    severity: str
    rule_id: str
    rule_name: str
    path: str
    line: int  # 1-based; 0 = whole file
    secret: str  # raw value; only ever printed through finding_view()
    context: str  # raw line (or a safe stand-in for keys)
    label: Optional[str] = None  # fixed display text instead of the masked secret
    entropy: Optional[float] = None
    line_secrets: Tuple[str, ...] = ()  # every secret found on this line, masked in context


@dataclass
class FileResult:
    path: str
    status: str  # scanned | binary | size | type | special | perm | error
    findings: List[Finding] = field(default_factory=list)


@dataclass
class Config:
    max_bytes: int = int(DEFAULT_MAX_SIZE_MB * 1024 * 1024)
    entropy_min: float = DEFAULT_ENTROPY
    include_hidden: bool = True
    follow_symlinks: bool = False
    excludes: Tuple[str, ...] = ()


@dataclass
class Stats:
    scanned: int = 0
    binary: int = 0
    size: int = 0
    type: int = 0
    special: int = 0
    perm: int = 0
    error: int = 0

    def add(self, status: str) -> None:
        setattr(self, status, getattr(self, status) + 1)


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #


def _r(rule_id: str, name: str, pattern: str, severity: str, **kw: object) -> Rule:
    return Rule(rule_id, name, re.compile(pattern), severity, **kw)  # type: ignore[arg-type]


# A value that may be single-, double- or back-quoted (quotes stripped later).
_Q = r"""(?:'[^'\n]+'|"[^"\n]+"|[^\s'"]+)"""
_GENERIC_KEYS = (
    r"(?:pass(?:word|wd|wort|phrase)?|pwd|secret|token|api_?key|apikey|access_?key|auth_?key"
    r"|private_?key|client_?secret|credentials?)"
)

RULES: Tuple[Rule, ...] = (
    # --- keys ------------------------------------------------------------- #
    _r(
        "private-key",
        "Private key",
        r"-----BEGIN (?P<s>(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----",
        "high",
        prefilter=("private key",),
        kind="private_key",
    ),
    _r(
        "putty-key",
        "PuTTY private key",
        r"^PuTTY-User-Key-File-\d+:\s*(?P<s>\S+)",
        "high",
        prefilter=("putty-user-key-file",),
        kind="putty_key",
    ),
    # --- vendor tokens ---------------------------------------------------- #
    _r(
        "aws-access-key",
        "AWS access key ID",
        r"(?<![A-Z0-9])(?P<s>(?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Z0-9])",
        "high",
        prefilter=("akia", "asia"),
    ),
    _r(
        "aws-secret-key",
        "AWS secret access key",
        r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*(?::|=>?)\s*[\"']?"
        r"(?P<s>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
        "high",
        prefilter=("secret",),
    ),
    _r(
        "aws-secret-near-key",
        "Possible AWS secret key (near AWS context)",
        r"(?<=[=:\"',|\s])(?=[A-Za-z0-9/+]*[a-z])(?=[A-Za-z0-9/+]*[A-Z]{2})"
        r"(?=[A-Za-z/+]*[0-9])"
        r"(?P<s>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=._-])",
        "high",
        entropy_min=4.2,
        context_keywords=("akia", "asia", "aws"),
        strict=True,
    ),
    _r(
        "github-token",
        "GitHub token",
        r"(?<![A-Za-z0-9_])(?P<s>gh[pousr]_[A-Za-z0-9]{36,255})(?![A-Za-z0-9_])",
        "high",
        prefilter=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    _r(
        "github-pat",
        "GitHub fine-grained PAT",
        r"(?P<s>github_pat_[A-Za-z0-9_]{60,255})",
        "high",
        prefilter=("github_pat_",),
    ),
    _r(
        "gitlab-pat",
        "GitLab personal access token",
        r"(?P<s>glpat-[A-Za-z0-9_-]{20,})",
        "high",
        prefilter=("glpat-",),
    ),
    _r(
        "slack-token",
        "Slack token",
        r"(?<![A-Za-z0-9-])(?P<s>xox[abeprs]-[A-Za-z0-9-]{10,250})",
        "high",
        prefilter=("xoxa-", "xoxb-", "xoxe-", "xoxp-", "xoxr-", "xoxs-"),
    ),
    _r(
        "slack-webhook",
        "Slack webhook URL",
        r"(?P<s>https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9+/_-]{20,})",
        "med",
        prefilter=("hooks.slack.com",),
    ),
    _r(
        "discord-bot-token",
        "Discord bot token",
        r"(?<![A-Za-z0-9_-])(?P<s>[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})"
        r"(?![A-Za-z0-9_-])",
        "high",
        context_keywords=("discord", "bot", "token"),
    ),
    _r(
        "discord-webhook",
        "Discord webhook URL",
        r"(?P<s>https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,})",
        "med",
        prefilter=("discord",),
    ),
    _r(
        "stripe-secret",
        "Stripe live secret key",
        r"(?<![A-Za-z0-9])(?P<s>(?:sk|rk)_live_[A-Za-z0-9]{20,247})",
        "high",
        prefilter=("sk_live_", "rk_live_"),
    ),
    _r(
        "google-api-key",
        "Google API key",
        r"(?P<s>AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])",
        "high",
        prefilter=("aiza",),
    ),
    _r(
        "gcp-service-account",
        "GCP service account key",
        r"\"private_key_id\"\s*:\s*\"(?P<s>[a-f0-9]{40})\"",
        "high",
        prefilter=("private_key_id",),
    ),
    _r(
        "openai-key",
        "OpenAI API key",
        r"(?P<s>sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})",
        "high",
        prefilter=("t3blbkfj",),
    ),
    _r(
        "anthropic-key",
        "Anthropic API key",
        r"(?P<s>sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120})",
        "high",
        prefilter=("sk-ant-",),
    ),
    _r(
        "sendgrid-key",
        "SendGrid API key",
        r"(?P<s>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})",
        "high",
        prefilter=("sg.",),
    ),
    _r(
        "npm-token",
        "npm access token",
        r"(?<![A-Za-z0-9_])(?P<s>npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])",
        "high",
        prefilter=("npm_",),
    ),
    _r(
        "npmrc-auth",
        "npm registry auth",
        r"(?:^|:)_auth(?:Token)?\s*=\s*(?P<s>[^\s'\"]{8,})",
        "high",
        prefilter=("_auth",),
        file_globs=(".npmrc", "*.npmrc", "npmrc"),
        strict=True,
    ),
    _r(
        "jwt",
        "JSON Web Token",
        r"(?<![A-Za-z0-9_-])(?P<s>eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})",
        "med",
        prefilter=("eyj",),
    ),
    # --- URLs with embedded credentials ----------------------------------- #
    _r(
        "connection-string",
        "Database/queue connection string with password",
        r"(?i)(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver"
        r"|ldaps?|s?ftp|smtps?)://[^:/\s'\"@]*:(?P<s>[^@\s'\"/]+)@[^\s'\"/]+",
        "high",
        prefilter=(
            "sql://",
            "mariadb://",
            "postgres",
            "mongodb",
            "redis",
            "amqp",
            "sqlserver://",
            "ldap",
            "ftp://",
            "smtp",
        ),
        strict=True,
    ),
    _r(
        "url-credentials",
        "URL with embedded credentials",
        r"(?i)\bhttps?://[^:/\s'\"@]+:(?P<s>[^@\s'\"/]{3,})@[A-Za-z0-9.-]+",
        "high",
        prefilter=("://",),
        strict=True,
    ),
    _r(
        "basic-auth-header",
        "HTTP Basic auth header",
        r"(?i)authorization[\"']?\s*[:=]\s*[\"']?basic\s+(?P<s>[A-Za-z0-9+/]{12,}={0,2})",
        "high",
        prefilter=("basic",),
    ),
    _r(
        "bearer-token",
        "HTTP Bearer token",
        r"(?i)\bbearer\s+(?P<s>[A-Za-z0-9._~+/-]{20,}=*)",
        "med",
        prefilter=("bearer",),
        strict=True,
    ),
    # --- shell history / command lines ------------------------------------ #
    _r(
        "mysql-cli-password",
        "MySQL password on command line",
        r"\bmysql(?:dump|admin|import|show|sh)?\b[^\n|;&]*?\s-p(?P<s>" + _Q + ")",
        "high",
        prefilter=("mysql",),
    ),
    _r(
        "sshpass",
        "sshpass password",
        r"\bsshpass\b[^\n|;&]*?\s-p\s*(?P<s>" + _Q + ")",
        "high",
        prefilter=("sshpass",),
    ),
    _r(
        "curl-basic-auth",
        "curl user:password",
        r"\bcurl\b[^\n|;&]*?\s(?:-u|--user)\s*['\"]?[^:\s'\"]+:(?P<s>[^\s'\"]+)",
        "high",
        prefilter=("curl",),
    ),
    _r(
        "smb-user-password",
        "user%password on command line",
        r"(?:\s-U|--user(?:name)?)[=\s]+['\"]?[^%\s'\"]+%(?P<s>[^\s'\"]+)",
        "high",
        prefilter=("-u", "--user"),
    ),
    _r(
        "sudo-stdin-password",
        "Password piped into sudo -S",
        r"\becho\s+(?:-n\s+)?(?P<s>" + _Q + r")\s*\|\s*sudo\s+(?:-\w+\s+)*-S",
        "high",
        prefilter=("sudo",),
    ),
    _r(
        "sql-identified-by",
        "SQL password (IDENTIFIED BY)",
        r"(?i)\b(?:user|role|login)\b.*?\bidentified\s+(?:with\s+\w+\s+)?by\s+"
        r"(?P<s>'[^'\n]+'|\"[^\"\n]+\")",
        "high",
        prefilter=("identified",),
        strict=True,
    ),
    _r(
        "sql-password-literal",
        "SQL password literal",
        r"(?i)\b(?:encrypted\s+)?password\s+(?P<s>'[^'\n]{4,}')",
        "med",
        prefilter=("password '",),
        strict=True,
    ),
    _r(
        "cli-password-flag",
        "--password flag",
        r"(?<![\w-])--(?:db-?|http-|ftp-|admin-|bind-|root-)?pass(?:word|wd)?(?:=|\s+)"
        r"(?P<s>'[^'\n]+'|\"[^\"\n]+\"|[^\s'\"-][^\s'\"]*)",
        "med",
        prefilter=(
            "--pass",
            "--db-pass",
            "--dbpass",
            "--http-pass",
            "--ftp-pass",
            "--admin-pass",
            "--bind-pass",
            "--root-pass",
        ),
        strict=True,
    ),
    # --- specific credential files ---------------------------------------- #
    _r(
        "docker-auth",
        "Docker registry auth",
        r"\"auth\"\s*:\s*\"(?P<s>[A-Za-z0-9+/]{12,}={0,2})\"",
        "high",
        prefilter=('"auth"',),
    ),
    _r(
        "netrc-password",
        ".netrc password",
        r"\bpassword\s+(?P<s>\S+)",
        "high",
        prefilter=("password",),
        file_globs=(".netrc", "_netrc"),
        strict=True,
    ),
    _r(
        "pgpass-entry",
        ".pgpass password",
        r"^[^:#\s][^:]*:(?:\d+|\*):[^:]+:[^:]+:(?P<s>.+)$",
        "high",
        file_globs=(".pgpass", "pgpass.conf"),
    ),
    _r(
        "unix-password-hash",
        "Password hash (shadow/htpasswd)",
        r"^[A-Za-z0-9._-]+:(?P<s>\$(?:1|2[abxy]?|5|6|y|gy|7|apr1|sha1|argon2id?|argon2i)\$[^:\s]+)"
        r"(?::|$)",
        "high",
        prefilter=("$1$", "$2", "$5$", "$6$", "$y$", "$gy$", "$7$", "$apr1$", "$sha1$", "$argon2"),
    ),
    # --- generic keyword = value (lowest priority) ------------------------ #
    _r(
        "php-define-secret",
        "PHP define() secret",
        r"define\(\s*['\"](?P<k>\w*(?i:password|pass|key|secret|salt|token)\w*)['\"]\s*,\s*"
        r"(?P<s>'[^'\n]{4,}'|\"[^\"\n]{4,}\")",
        "med",
        prefilter=("define",),
        generic=True,
    ),
    _r(
        "xml-secret",
        "XML secret element",
        r"(?i)<(?P<k>(?:\w+:)?(?:password|passwd|pwd|secret|api_?key|access_?key|token"
        r"|client_?secret))\b[^>]*>(?P<s>[^<\n]{4,})</",
        "med",
        prefilter=("password>", "passwd>", "pwd>", "secret>", "key>", "token>"),
        generic=True,
    ),
    _r(
        "generic-secret",
        "Generic secret assignment",
        r"(?i)" + _GENERIC_KEYS + r"(?:_?key)?[\"']?\s*(?::=|=>|:|=)\s*"
        r"(?P<s>\"[^\"\n]{6,200}\"|'[^'\n]{6,200}'|`[^`\n]{6,200}`|[^\s\"'`;&<>,]{6,200})",
        "med",
        prefilter=("pass", "pwd", "secret", "token", "key", "cred"),
        generic=True,
    ),
)

FILE_RULES: Tuple[FileRule, ...] = (
    FileRule("keepass-db", "KeePass database", "med", ("*.kdbx", "*.kdb")),
    FileRule(
        "keystore", "PKCS#12 / Java keystore", "med", ("*.p12", "*.pfx", "*.jks", "*.keystore")
    ),
    FileRule(
        "gcloud-credential-db",
        "gcloud credential database",
        "high",
        ("credentials.db", "access_tokens.db"),
        path_contains="/gcloud/",
    ),
)

# --------------------------------------------------------------------------- #
# Pure helpers: entropy, masking, placeholders
# --------------------------------------------------------------------------- #


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def mask(value: str) -> str:
    """Keep the first 4 and last 2 chars; values of 8 chars or fewer show only their length."""
    if len(value) <= 8:
        return "[{} chars]".format(len(value))
    return value[:4] + "*" * min(len(value) - 6, MAX_STARS) + value[-2:]


def strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"`":
        return value[1:-1]
    return value


_LIGHT_PLACEHOLDER_RES = (
    re.compile(r"^\$[({A-Za-z_]"),  # $VAR, ${VAR}, $(cmd)
    re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$"),  # %VAR%
    re.compile(r"^\{\{.*\}\}$"),  # {{ template }}
    re.compile(r"^<[^>]*>$"),  # <your-key>
    re.compile(r"^\[[^\]]*\]$"),  # [REDACTED]
    re.compile(r"([xX*#0.])\1{5,}"),  # xxxxxx, ******, 000000
    re.compile(r"%[sdr]|%\(\w+\)[sdr]|\{\}"),  # format strings
)
_PLACEHOLDER_WORDS = frozenset("""
    changeme change_me changeit password passwd pass secret token apikey api_key example sample
    dummy placeholder redacted removed hidden null none nil true false undefined empty default
    test testing todo fixme notset not_set required optional string value foobar foo bar
    """.split())
_PLACEHOLDER_SUBSTRINGS = (
    "your_", "your-", "yourpass", "your pass", "your secret", "your token", "your key",
    "example", "changeme", "change_me", "change-me", "change_this", "placeholder", "redacted",
    "put your unique phrase", "dummy", "insert_", "insert-", "replace_me", "replaceme",
    "replace-me", "xxxx", "****", "....", "<", ">", "{{", "}}",
    "os.environ", "getenv", "process.env", "env(", "env[", "secrets.",
)  # fmt: skip
_PATH_LIKE = re.compile(r"^(?:/|~/|\./|\.\./)[\w./@-]*$")
_URL_LIKE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
_REGEX_LIKE = re.compile(r"^\^|\\[dws]|\[[a-zA-Z0-9]-[a-zA-Z0-9]|\{\d+,\d*\}")
_CALL_LIKE = re.compile(r"^[A-Za-z_][\w.]*\(")  # gets(buf), verify(x)
_DOTTED_IDENT = re.compile(r"^[A-Za-z_]+(?:\.[A-Za-z_]+)+$")  # Foo.NextMarker
_IDENT = re.compile(r"^[A-Za-z_]+$")


def is_placeholder(value: str, strict: bool = False) -> bool:
    """True if `value` looks like a template/placeholder rather than a real secret.

    The light check (all rules) catches variable references and filler characters.
    The strict check (generic/keyword rules) also uses word lists and shape heuristics.
    """
    v = value.strip()
    if not v:
        return True
    if any(rx.search(v) for rx in _LIGHT_PLACEHOLDER_RES):
        return True
    if len(v) >= 6 and len(set(v)) <= 3:
        return True
    if not strict:
        return False
    low = v.lower()
    if low in _PLACEHOLDER_WORDS or re.sub(r"[^a-z0-9]", "", low) in _PLACEHOLDER_WORDS:
        return True
    if any(s in low for s in _PLACEHOLDER_SUBSTRINGS):
        return True
    if v.isdigit() or _PATH_LIKE.match(v) or _URL_LIKE.match(v) or low.startswith("arn:"):
        return True
    if _REGEX_LIKE.search(v) or len(v.split()) > 4:  # regex patterns, prose
        return True
    # PEM header, YAML tags (!vault, !Ref)
    return v.startswith("-----") or bool(re.match(r"^![A-Za-z]", v))


_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sanitize(text: str) -> str:
    """Make text safe to print: no terminal escapes, no unencodable surrogates."""
    text = text.encode("utf-8", "backslashreplace").decode("utf-8", "replace")
    return _CONTROL_CHARS.sub("?", text.replace("\t", " "))


# --------------------------------------------------------------------------- #
# Private key description (never prints the key body)
# --------------------------------------------------------------------------- #

_OID_ALGOS = {
    bytes.fromhex("2a864886f70d010101"): "RSA",
    bytes.fromhex("2a8648ce3d0201"): "EC",
    bytes.fromhex("2a8648ce380401"): "DSA",
    bytes.fromhex("2b6570"): "Ed25519",
    bytes.fromhex("2b6571"): "Ed448",
}


def _der_tlv(data: bytes, off: int) -> Tuple[int, int, int]:
    """Return (tag, value_start, value_end) of the DER element at `off`."""
    tag = data[off]
    length = data[off + 1]
    off += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[off : off + n], "big")
        off += n
    if off + length > len(data):
        raise ValueError("truncated DER")
    return tag, off, off + length


def _der_children(data: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    out = []
    off = start
    while off < end:
        tag, vs, ve = _der_tlv(data, off)
        out.append((tag, vs, ve))
        off = ve
    return out


def _int_bits(data: bytes) -> int:
    return int.from_bytes(data, "big").bit_length()


def _parse_der_key(kind: str, der: bytes) -> Tuple[Optional[str], Optional[int]]:
    _, s, e = _der_tlv(der, 0)
    kids = _der_children(der, s, e)
    if kind in ("RSA", "DSA"):  # PKCS#1 RSA / OpenSSL DSA: SEQ { INT ver, INT n|p, ... }
        _, vs, ve = kids[1]
        return kind, _int_bits(der[vs:ve])
    if kind == "EC":  # SEC1: SEQ { INT 1, OCTET priv, ... }
        _, vs, ve = kids[1]
        return "EC", (ve - vs) * 8
    if kind == "":  # PKCS#8: SEQ { INT 0, SEQ { OID alg, ... }, OCTET inner }
        _, as_, ae = kids[1]
        _, os_, oe = _der_children(der, as_, ae)[0]
        algo = _OID_ALGOS.get(der[os_:oe])
        _, is_, ie = kids[2]
        inner = der[is_:ie]
        if algo in ("RSA", "EC"):
            return _parse_der_key(algo, inner)
        if algo in ("Ed25519", "Ed448"):
            return algo, 256 if algo == "Ed25519" else 448
        return algo, None
    return None, None


def _ssh_string(data: bytes, off: int) -> Tuple[bytes, int]:
    n = int.from_bytes(data[off : off + 4], "big")
    off += 4
    if off + n > len(data):
        raise ValueError("truncated ssh string")
    return data[off : off + n], off + n


def _parse_openssh_key(blob: bytes) -> Tuple[Optional[str], Optional[int], bool]:
    magic = b"openssh-key-v1\x00"
    if not blob.startswith(magic):
        return None, None, False
    off = len(magic)
    cipher, off = _ssh_string(blob, off)
    _kdf, off = _ssh_string(blob, off)
    _kdfopts, off = _ssh_string(blob, off)
    off += 4  # number of keys
    pub, off = _ssh_string(blob, off)
    ktype, poff = _ssh_string(pub, 0)
    encrypted = cipher != b"none"
    if ktype == b"ssh-rsa":
        _e, poff = _ssh_string(pub, poff)
        n, poff = _ssh_string(pub, poff)
        return "RSA", _int_bits(n), encrypted
    if ktype == b"ssh-dss":
        p, poff = _ssh_string(pub, poff)
        return "DSA", _int_bits(p), encrypted
    if ktype == b"ssh-ed25519":
        return "Ed25519", 256, encrypted
    if ktype.startswith(b"ecdsa-sha2-nistp"):
        return "ECDSA", int(ktype[len(b"ecdsa-sha2-nistp") :]), encrypted
    return ktype.decode("ascii", "replace"), None, encrypted


def describe_private_key(
    header: str, lines: Sequence[str], idx: int, match_end: int
) -> Tuple[str, int, bool]:
    """Describe a PEM private key starting at lines[idx].

    Returns (label, index of the END line or idx if not found, encrypted).
    """
    kind = header.replace("PRIVATE KEY BLOCK", "").replace("PRIVATE KEY", "").strip()
    rest = lines[idx][match_end:]
    end = idx
    body: List[str] = []
    if "\\n" in rest:  # key embedded in a JSON/YAML string with escaped newlines
        for part in rest.split("\\n")[1:]:
            if "-----END" in part:
                break
            body.append(part)
    else:
        for j in range(idx + 1, min(len(lines), idx + MAX_KEY_LINES)):
            if "-----END" in lines[j]:
                end = j
                break
            body.append(lines[j])
    encrypted = kind == "ENCRYPTED"
    b64 = []
    for raw in body:
        s = raw.strip().strip("\"',")
        if ":" in s:  # PEM headers: Proc-Type, DEK-Info, Version, Comment
            encrypted = encrypted or "ENCRYPTED" in s.upper()
            continue
        b64.append(s)

    algo: Optional[str] = None
    bits: Optional[int] = None
    if kind in ("PGP", "ENCRYPTED"):
        algo = kind
    else:
        data = "".join(b64)
        data += "=" * (-len(data) % 4)
        try:
            blob = base64.b64decode(data)
            if kind == "OPENSSH":
                algo, bits, enc = _parse_openssh_key(blob)
                encrypted = encrypted or enc
                algo = "OPENSSH " + algo if algo else "OPENSSH"
            else:
                algo, bits = _parse_der_key(kind, blob)
        except (binascii.Error, ValueError, IndexError):
            pass
        algo = algo or kind or "unknown"

    parts = [algo]
    if kind not in ("PGP", "ENCRYPTED"):
        parts.append("{}-bit".format(bits) if bits else "?-bit")
    if encrypted:
        parts.append("encrypted")
    label = "PGP PRIVATE KEY BLOCK" if kind == "PGP" else "PRIVATE KEY"
    return "{} ({})".format(label, ", ".join(parts)), end, encrypted


def describe_putty_key(algo: str, lines: Sequence[str], idx: int) -> Tuple[str, bool]:
    encrypted = False
    for j in range(idx + 1, min(len(lines), idx + 4)):
        if lines[j].lower().startswith("encryption:"):
            encrypted = lines[j].split(":", 1)[1].strip().lower() != "none"
    parts = [algo] + (["encrypted"] if encrypted else [])
    return "PUTTY KEY ({})".format(", ".join(parts)), encrypted


# --------------------------------------------------------------------------- #
# Scanning
# --------------------------------------------------------------------------- #


def _lines_with(lower_text: str, starts: Sequence[int], keywords: Sequence[str]) -> Set[int]:
    """Indices of lines containing any keyword (str.find runs in C; one hit per line)."""
    out: Set[int] = set()
    n = len(starts)
    for kw in keywords:
        pos = lower_text.find(kw)
        while pos != -1:
            li = bisect.bisect_right(starts, pos) - 1
            out.add(li)
            if li + 1 >= n:
                break
            pos = lower_text.find(kw, starts[li + 1])
    return out


def _near(hits: Set[int], n: int) -> Set[int]:
    near: Set[int] = set()
    for i in hits:
        near.update(range(max(0, i - CONTEXT_WINDOW), min(n, i + CONTEXT_WINDOW + 1)))
    return near


def _overlaps(span: Tuple[int, int], spans: Sequence[Tuple[int, int]]) -> bool:
    return any(span[0] < e and s < span[1] for s, e in spans)


def apply_rules(
    lines: Sequence[str], path: str, entropy_min: float = DEFAULT_ENTROPY
) -> List[Finding]:
    """Run every content rule over `lines` (the contents of `path`)."""
    base = os.path.basename(path)
    is_code = os.path.splitext(base)[1].lower() in CODE_EXTENSIONS
    rules = [
        r for r in RULES if not r.file_globs or any(fnmatch.fnmatch(base, g) for g in r.file_globs)
    ]
    n = len(lines)
    lower_text = "\n".join(lines).lower()
    lower = lower_text.split("\n")
    if len(lower) != n:  # str.lower() never adds newlines, but stay safe
        lower = [line.lower() for line in lines]
        lower_text = "\n".join(lower)
    starts: List[int] = []
    off = 0
    for line in lower:
        starts.append(off)
        off += len(line) + 1

    # Candidate lines per rule, found in C: lines containing a prefilter keyword,
    # restricted to lines near a context keyword. Rules with no hits are dropped.
    per_line: Dict[int, List[Rule]] = {}
    for rule in rules:
        cand: Optional[Set[int]] = None  # None = every line
        if rule.prefilter:
            cand = _lines_with(lower_text, starts, rule.prefilter)
        if rule.context_keywords:
            near = _near(_lines_with(lower_text, starts, rule.context_keywords), n)
            cand = near if cand is None else cand & near
        for i in range(n) if cand is None else cand:
            per_line.setdefault(i, []).append(rule)  # keeps RULES priority order
    pem_lines = _lines_with(lower_text, starts, ("-----begin ",))
    todo = sorted(set(per_line) | pem_lines)
    if not per_line:
        return []

    findings: List[Finding] = []
    skip_until = -1
    for i in todo:
        if i <= skip_until:
            continue  # inside a PEM body
        line = lines[i]
        secret_spans: List[Tuple[int, int]] = []
        full_spans: List[Tuple[int, int]] = []
        line_findings: List[Finding] = []
        for rule in per_line.get(i, ()):
            has_s = "s" in rule.regex.groupindex
            for m in rule.regex.finditer(line):
                span = m.span("s") if has_s else m.span()
                if _overlaps(span, secret_spans) or (rule.generic and _overlaps(span, full_spans)):
                    continue
                raw = m.group("s") if has_s else m.group(0)
                result = _evaluate(rule, m, raw, lines, i, path, is_code, entropy_min)
                if result is None:
                    continue
                finding, key_end = result
                skip_until = max(skip_until, key_end)
                secret_spans.append(span)
                full_spans.append(m.span())
                line_findings.append(finding)
        secrets = tuple(f.secret for f in line_findings if f.secret)
        for f in line_findings:
            f.line_secrets = secrets
        findings.extend(line_findings)
        if "-----begin " in lower[i] and "private key" not in lower[i]:
            skip_until = max(skip_until, _pem_end(lower, i))  # certificate/public key body
    return findings


def _pem_end(lower: Sequence[str], start: int) -> int:
    for j in range(start + 1, min(len(lower), start + MAX_KEY_LINES)):
        if "-----end " in lower[j]:
            return j
    return start


def _evaluate(
    rule: Rule,
    m: re.Match,
    raw: str,
    lines: Sequence[str],
    i: int,
    path: str,
    is_code: bool,
    entropy_min: float,
) -> Optional[Tuple[Finding, int]]:
    """Judge one regex match. Returns (finding, last line index of a key body or -1)."""
    if rule.kind == "private_key":
        label, end, encrypted = describe_private_key(raw, lines, i, m.end())
        sev = "med" if encrypted else rule.severity
        # Context is only the BEGIN marker: the body may follow on the same line (JSON \n).
        f = Finding(sev, rule.id, rule.name, path, i + 1, "", m.group(0), label=label)
        return f, (end if end > i else -1)
    if rule.kind == "putty_key":
        label, encrypted = describe_putty_key(raw, lines, i)
        sev = "med" if encrypted else rule.severity
        f = Finding(sev, rule.id, rule.name, path, i + 1, "", m.group(0).strip(), label=label)
        return f, -1

    value = strip_quotes(raw.strip())
    quoted = value != raw.strip()
    if is_placeholder(value, strict=rule.strict or rule.generic):
        return None
    if rule.generic:
        if is_code and not quoted:
            return None  # `password = get_password()` is code, not a literal
        if _looks_like_identifier(value, m.group(0)):
            return None
    ent = shannon_entropy(value)
    if rule.entropy_min is not None and ent < rule.entropy_min:
        return None
    severity = rule.severity
    if rule.generic and ent < entropy_min:
        severity = "low"
    return Finding(severity, rule.id, rule.name, path, i + 1, value, lines[i], entropy=ent), -1


def _looks_like_identifier(value: str, matched: str) -> bool:
    """`"input_token": "NextToken"`, `spwd = getspnam(name)`: names, not secrets."""
    if _CALL_LIKE.match(value) or _DOTTED_IDENT.match(value):
        return True
    if _IDENT.match(value):  # a lone word that repeats the key word: NextToken, passwordField
        low = value.lower()
        return any(k in low for k in ("pass", "pwd", "secret", "token", "key", "cred"))
    return False


def scan_text(
    text: str, path: str = "<text>", entropy_min: float = DEFAULT_ENTROPY
) -> List[Finding]:
    """Convenience wrapper for tests and library use."""
    return apply_rules(text.splitlines(), path, entropy_min)


def match_file_rule(path: str) -> Optional[FileRule]:
    base = os.path.basename(path)
    for fr in FILE_RULES:
        if any(fnmatch.fnmatch(base, g) for g in fr.globs) and (
            fr.path_contains is None or fr.path_contains in path
        ):
            return fr
    return None


def is_high_value(path: str) -> bool:
    base = os.path.basename(path)
    if base in HISTORY_FILES:
        return True
    if any(fnmatch.fnmatch(base, g) for g in HIGH_VALUE_GLOBS):
        return True
    return any(part in path for part in HIGH_VALUE_PATH_PARTS)


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="ignore")
    return data.decode("utf-8", errors="ignore")


def scan_file(path: str, cfg: Config) -> FileResult:
    """Scan one file. Never raises for I/O or decoding problems."""
    try:
        st = os.stat(path)
    except PermissionError:
        return FileResult(path, "perm")
    except OSError:
        return FileResult(path, "error")
    if not stat.S_ISREG(st.st_mode):
        return FileResult(path, "special")  # FIFOs, sockets, devices: never open

    fr = match_file_rule(path)
    if fr is not None:
        f = Finding(fr.severity, fr.id, fr.name, path, 0, "", "", label="[file exists]")
        return FileResult(path, "scanned", [f])

    ext = os.path.splitext(path)[1].lower()
    high_value = is_high_value(path)
    if ext in SKIP_EXTENSIONS and not high_value:
        return FileResult(path, "type")
    if st.st_size > cfg.max_bytes:
        return FileResult(path, "size")

    try:
        with open(path, "rb") as fh:
            data = fh.read(cfg.max_bytes + 1)
    except PermissionError:
        return FileResult(path, "perm")
    except OSError:
        return FileResult(path, "error")

    head = data[:BINARY_SNIFF_BYTES]
    if b"\x00" in head and not head.startswith((b"\xff\xfe", b"\xfe\xff")):
        if not path.endswith(VIM_SWAP_EXTENSIONS):
            return FileResult(path, "binary")
        data = data.replace(b"\x00", b"\n")  # vim swap: recover the text fragments

    try:
        lines = _decode(data).splitlines()
        findings = apply_rules(lines, path, cfg.entropy_min)
    except Exception:  # noqa: BLE001 - a single weird file must never kill the scan
        return FileResult(path, "error")
    return FileResult(path, "scanned", findings)


# --------------------------------------------------------------------------- #
# Walking
# --------------------------------------------------------------------------- #


def _excluded(path: str, cfg: Config) -> bool:
    base = os.path.basename(path)
    return any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(base, g) for g in cfg.excludes)


def _skip_dir(path: str, name: str, cfg: Config) -> bool:
    if name in SKIP_DIR_NAMES:
        return True
    if path in SKIP_ABS_DIRS or any(path.startswith(d + "/") for d in SKIP_ABS_DIRS):
        return True
    if name == "objects" and os.path.basename(os.path.dirname(path)) == ".git":
        return True
    if not cfg.include_hidden and name.startswith(".") and name not in HIGH_VALUE_DIRS:
        return True
    return _excluded(path, cfg)


def iter_files(roots: Sequence[str], cfg: Config, stats: Stats) -> Iterator[str]:
    """Yield candidate file paths under `roots` (iterative, loop-safe)."""
    seen: Set[Tuple[int, int]] = set()
    stack: List[str] = []
    for root in roots:
        root = os.path.normpath(root)  # keep paths as the user typed them
        if os.path.isfile(root):
            yield root
        elif os.path.isdir(root):
            stack.append(root)
    stack.reverse()
    while stack:
        d = stack.pop()
        try:
            st = os.stat(d)
            key = (st.st_dev, st.st_ino)
            if key in seen:
                continue
            seen.add(key)
            with os.scandir(d) as it:
                entries = list(it)
        except PermissionError:
            stats.perm += 1
            continue
        except OSError:
            stats.error += 1
            continue
        subdirs = []
        for entry in sorted(entries, key=lambda e: e.name):
            try:
                if entry.is_symlink() and not cfg.follow_symlinks:
                    continue
                if entry.is_dir(follow_symlinks=cfg.follow_symlinks):
                    if not _skip_dir(entry.path, entry.name, cfg):
                        subdirs.append(entry.path)
                elif entry.is_file(follow_symlinks=cfg.follow_symlinks):
                    if _excluded(entry.path, cfg):
                        continue
                    if (
                        not cfg.include_hidden
                        and entry.name.startswith(".")
                        and not is_high_value(entry.path)
                    ):
                        continue
                    yield entry.path
            except OSError:
                stats.error += 1
        stack.extend(reversed(subdirs))


def scan_paths(roots: Sequence[str], cfg: Config, threads: int) -> Tuple[List[Finding], Stats]:
    stats = Stats()
    findings: List[Finding] = []
    max_pending = max(1, threads) * 64

    def collect(fut: Future) -> None:
        res = fut.result()
        stats.add(res.status)
        findings.extend(res.findings)

    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        pending: Set[Future] = set()
        for path in iter_files(roots, cfg, stats):
            pending.add(pool.submit(scan_file, path, cfg))
            if len(pending) >= max_pending:
                done, pending = wait(pending, return_when=FIRST_COMPLETED)
                for fut in done:
                    collect(fut)
        for fut in pending:
            collect(fut)
    return findings, stats


# --------------------------------------------------------------------------- #
# Output (every format goes through finding_view, which does the masking)
# --------------------------------------------------------------------------- #


def finding_view(f: Finding, raw: bool = False) -> Dict[str, object]:
    """The only way a Finding is turned into printable data. Masks unless raw=True."""
    if f.label is not None:
        value = f.label
    else:
        value = f.secret if raw else mask(f.secret)

    ctx = f.context
    if not raw:
        for s in sorted(
            set(f.line_secrets) | ({f.secret} if f.secret else set()), key=len, reverse=True
        ):
            ctx = ctx.replace(s, mask(s))
    ctx = sanitize(ctx)
    if len(ctx) > CONTEXT_WIDTH:  # window around the (masked) secret
        pos = ctx.find(value) if f.label is None else 0
        start = max(0, min(pos - CONTEXT_WIDTH // 3, len(ctx) - CONTEXT_WIDTH)) if pos >= 0 else 0
        ctx = ("..." if start else "") + ctx[start : start + CONTEXT_WIDTH] + "..."
    return {
        "severity": f.severity,
        "rule_id": f.rule_id,
        "rule": f.rule_name,
        "path": sanitize(f.path),
        "line": f.line or None,
        "value": sanitize(value),
        "context": ctx.strip(),
        "entropy": round(f.entropy, 2) if f.entropy is not None else None,
        "masked": not raw,
    }


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-SEV_RANK[f.severity], f.path, f.line, f.rule_id))


_COLORS = {"high": "\033[1;31m", "med": "\033[33m", "low": "\033[36m"}
_RESET = "\033[0m"


def _location(v: Dict[str, object]) -> str:
    return "{}:{}".format(v["path"], v["line"]) if v["line"] else str(v["path"])


def _cut(text: str, width: int, left: bool = False) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return "..." + text[-(width - 3) :] if left else text[: width - 3] + "..."


def format_table(views: List[Dict[str, object]], color: bool, width: int, raw: bool = False) -> str:
    headers = ["SEVERITY", "RULE", "FILE:LINE", "RAW VALUE" if raw else "MASKED VALUE", "CONTEXT"]
    rows = [
        [
            str(v["severity"]).upper(),
            str(v["rule_id"]),
            _location(v),
            str(v["value"]),
            str(v["context"]),
        ]
        for v in views
    ]
    caps = [8, 24, 60, 44]
    widths = [min(max([len(headers[c])] + [len(r[c]) for r in rows]), caps[c]) for c in range(4)]
    ctx_w = max(20, width - sum(widths) - 3 * 4)
    out = [" | ".join(h.ljust(w) for h, w in zip(headers, widths + [ctx_w], strict=False)).rstrip()]
    out.append("-+-".join("-" * w for w in widths + [ctx_w]))
    for r, v in zip(rows, views, strict=False):
        cells = [
            _cut(r[0], widths[0]).ljust(widths[0]),
            _cut(r[1], widths[1]).ljust(widths[1]),
            _cut(r[2], widths[2], left=True).ljust(widths[2]),
            _cut(r[3], widths[3]).ljust(widths[3]),
            _cut(r[4], ctx_w),
        ]
        if color:
            cells[0] = _COLORS[str(v["severity"])] + cells[0] + _RESET
        out.append(" | ".join(cells).rstrip())
    return "\n".join(out)


def _md_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")


def format_markdown(views: List[Dict[str, object]]) -> str:
    out = [
        "| Severity | Rule | File:Line | Value | Context |",
        "|---|---|---|---|---|",
    ]
    for v in views:
        out.append(
            "| {} | {} | `{}` | `{}` | `{}` |".format(
                str(v["severity"]).upper(),
                _md_escape(str(v["rule_id"])),
                _md_escape(_location(v)),
                _md_escape(str(v["value"])),
                _md_escape(str(v["context"])),
            )
        )
    return "\n".join(out)


def format_json(views: List[Dict[str, object]]) -> str:
    return json.dumps(views, indent=2, ensure_ascii=False)


def summary_counts(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {s: 0 for s in reversed(SEVERITIES)}
    for f in findings:
        counts[f.severity] += 1
    return counts


def format_summary(stats: Stats, findings: Sequence[Finding], elapsed: float) -> str:
    counts = summary_counts(findings)
    skipped = "{} binary, {} too large, {} by type".format(stats.binary, stats.size, stats.type)
    errors = "{} permission denied, {} other errors".format(stats.perm, stats.error)
    return (
        "Scanned {} files in {:.2f}s (skipped: {}; {})\n"
        "Findings: {} high, {} med, {} low".format(
            stats.scanned, elapsed, skipped, errors, counts["high"], counts["med"], counts["low"]
        )
    )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="credsweep",
        description="Local credential hunter. Finds secrets on disk and masks them in the output.",
        epilog=ETHICS,
    )
    p.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="files/directories to scan (default: {})".format(", ".join(DEFAULT_PATHS)),
    )
    p.add_argument("-o", "--output", choices=("table", "json", "md"), default="table")
    p.add_argument("--raw", action="store_true", help="show unmasked secrets (prints a warning)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low")
    hidden = p.add_mutually_exclusive_group()
    hidden.add_argument(
        "--include-hidden",
        dest="include_hidden",
        action="store_true",
        default=True,
        help="scan dotfiles and dot-directories (default)",
    )
    hidden.add_argument(
        "--no-hidden",
        dest="include_hidden",
        action="store_false",
        help="skip dotfiles, except known credential files (.env, .aws/, histories, ...)",
    )
    p.add_argument(
        "--max-size",
        type=float,
        default=DEFAULT_MAX_SIZE_MB,
        metavar="MB",
        help="skip files bigger than this (default: %(default)s)",
    )
    p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="extra exclude pattern, matched against path and basename (repeatable)",
    )
    p.add_argument("--threads", type=int, default=os.cpu_count() or 4, metavar="N")
    p.add_argument(
        "--entropy",
        type=float,
        default=DEFAULT_ENTROPY,
        metavar="BITS",
        help="entropy threshold for generic rules; below it they are 'low' (default: %(default)s)",
    )
    p.add_argument("--follow-symlinks", action="store_true", help="follow symlinks (loop-safe)")
    p.add_argument("--no-color", action="store_true", help="disable colors")
    p.add_argument(
        "--no-banner",
        action="store_true",
        help="skip the ASCII-art banner (it is only shown when stderr is a terminal)",
    )
    p.add_argument("-q", "--quiet", action="store_true", help="only print findings, no banner")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


_LOGO = (
    r"                    _",
    r"  ___ _ __ ___  __| |_____      _____  ___ _ __",
    r" / __| '__/ _ \/ _` / __\ \ /\ / / _ \/ _ \ '_ \ ",
    r"| (__| | |  __/ (_| \__ \\ V  V /  __/  __/ |_) |",
    r" \___|_|  \___|\__,_|___/ \_/\_/ \___|\___| .__/",
    r"                                          |_|",
)
_KEY = (
    "",
    "     .--.",
    "    /.-. '----------.",
    '    \\\'-\' .--"--""-"-\'',
    "     '--'",
    "",
)
_LOGO_WIDTH = 50


def render_banner(color: bool, width: int, raw: bool = False) -> str:
    """ASCII-art banner for interactive runs. Falls back to one line on narrow terminals."""

    def c(code: str, s: str) -> str:
        return "\033[{}m{}{}".format(code, s, _RESET) if color and s.strip() else s

    mode = "RAW MODE: secrets are NOT masked" if raw else "secrets masked by default"
    tagline = "local credential hunter  v{}  |  {}".format(__version__, mode)
    text_width = max(width - 2, 20)
    notes = [(("1;31" if raw else "2"), part) for part in textwrap.wrap(tagline, text_width)]
    notes += [("33", part) for part in textwrap.wrap(ETHICS, text_width)]
    footer = ["  " + c(code, part) for code, part in notes]
    if width < _LOGO_WIDTH + 2:
        return "\n".join(["  " + c("1;36", "credsweep")] + footer) + "\n"
    show_key = width >= _LOGO_WIDTH + max(len(k) for k in _KEY) + 2
    lines = []
    for logo, key in zip(_LOGO, _KEY, strict=False):
        line = c("1;36", logo.ljust(_LOGO_WIDTH) if show_key and key else logo)
        if show_key:
            line += c("33", key)
        lines.append(line.rstrip())
    return "\n".join(lines + footer) + "\n"


def _use_color(stream: object, disabled: bool) -> bool:
    if disabled or os.environ.get("NO_COLOR"):
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(errors="backslashreplace")  # type: ignore[attr-defined]

    err_color = _use_color(sys.stderr, args.no_color)
    if args.raw:
        msg = "WARNING: --raw is set, secrets will be printed UNMASKED. Do not share this output."
        print(("\033[1;31m" + msg + _RESET) if err_color else msg, file=sys.stderr)

    if args.paths:
        roots = []
        for p in args.paths:
            if os.path.exists(p):
                roots.append(p)
            else:
                print("credsweep: no such path: {}".format(sanitize(p)), file=sys.stderr)
    else:
        roots = [p for p in DEFAULT_PATHS if os.path.exists(p)]
    if not roots:
        print("credsweep: nothing to scan", file=sys.stderr)
        return 2

    if not args.quiet:
        targets = ", ".join(sanitize(r) for r in roots)
        if not args.no_banner and sys.stderr.isatty():
            width = shutil.get_terminal_size((80, 24)).columns
            print(render_banner(err_color, width, args.raw), file=sys.stderr)
            print("scanning: {}".format(targets), file=sys.stderr)
        else:
            print("credsweep {} - scanning: {}".format(__version__, targets), file=sys.stderr)

    cfg = Config(
        max_bytes=int(args.max_size * 1024 * 1024),
        entropy_min=args.entropy,
        include_hidden=args.include_hidden,
        follow_symlinks=args.follow_symlinks,
        excludes=tuple(args.exclude),
    )
    t0 = time.monotonic()
    findings, stats = scan_paths(roots, cfg, args.threads)
    elapsed = time.monotonic() - t0

    min_rank = SEV_RANK[args.min_severity]
    findings = sort_findings([f for f in findings if SEV_RANK[f.severity] >= min_rank])
    views = [finding_view(f, raw=args.raw) for f in findings]

    summary = format_summary(stats, findings, elapsed)
    if args.output == "json":
        print(format_json(views))
        if not args.quiet:
            print(summary, file=sys.stderr)
    elif args.output == "md":
        print(format_markdown(views) if views else "_No findings._")
        if not args.quiet:
            print("\n```\n{}\n```".format(summary))
    else:
        tty = sys.stdout.isatty()
        width = shutil.get_terminal_size((200, 24)).columns if tty else 200
        if views:
            print(format_table(views, _use_color(sys.stdout, args.no_color), width, args.raw))
        elif not args.quiet:
            print("No findings.")
        if not args.quiet:
            print("\n" + summary)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\ncredsweep: interrupted", file=sys.stderr)
        sys.exit(130)
