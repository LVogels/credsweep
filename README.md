# credsweep

A local credential hunter for Linux. It searches a filesystem for passwords, API keys,
tokens and private keys left in config files, shell history, `.env` files and backups,
and **masks every secret in its output**, so results can go straight into a screenshot or
a report.

> **Only run credsweep on systems you own or are explicitly authorized to test.**

- **One file, standard library only.** Runs anywhere with `python3` (3.8+), no `pip install`.
- **No network.** It never sends, uploads or uses what it finds.
- **Low noise.** Vendor-specific patterns, entropy, nearby-context checks and a
  placeholder filter (`changeme`, `${VAR}`, `<your-key>`, `os.environ[...]`, ...).
- **Safe output.** Masked by default in every format. Private key bodies are never printed.

<!-- TODO: demo GIF recorded on tests/fixtures (e.g. with `vhs` or `asciinema` + `agg`) -->

## Quick start

There is nothing to install. credsweep is one Python file that uses only the standard
library, so any box with `python3` (3.10 or newer) can run it.

```sh
# on your own machine
python3 credsweep.py --help

# on a target: copy the one file over and run it
scp credsweep.py user@target:/tmp/
ssh user@target 'python3 /tmp/credsweep.py'

# optional: make it a command
chmod +x credsweep.py && sudo cp credsweep.py /usr/local/bin/credsweep
credsweep --version
```

Run it as root (`sudo python3 credsweep.py`) to read other users' homes, `/root` and
protected files in `/etc`. As a normal user it scans what it can and counts the
rest as "permission denied" in the summary.

## Usage

```
credsweep [PATH ...] [options]
```

With no `PATH` it scans `/home`, `/root`, `/etc`, `/opt`, `/var/www`, `/srv` and `/tmp`
(the ones that exist). Each `PATH` can be a directory or a single file.

When you run it in a terminal it starts with a banner. The banner, progress and summary
go to **stderr** and findings go to **stdout**, so piping or redirecting the output
gets you only the findings, and the banner is left out whenever stderr isn't a terminal.

```
$ python3 credsweep.py tests/fixtures
                    _
  ___ _ __ ___  __| |_____      _____  ___ _ __        .--.
 / __| '__/ _ \/ _` / __\ \ /\ / / _ \/ _ \ '_ \      /.-. '----------.
| (__| | |  __/ (_| \__ \\ V  V /  __/  __/ |_) |     \'-' .--"--""-"-'
 \___|_|  \___|\__,_|___/ \_/\_/ \___|\___| .__/       '--'
                                          |_|
  local credential hunter  v0.1.0  |  secrets masked by default
  Only run credsweep on systems you own or are explicitly authorized to test.

scanning: tests/fixtures
SEVERITY | RULE               | FILE:LINE                                    | MASKED VALUE                           | CONTEXT
---------+--------------------+----------------------------------------------+----------------------------------------+-----------------------------------------------------------
HIGH     | aws-access-key     | tests/fixtures/home/alice/.aws/credentials:2 | AKIA**************LE                   | aws_access_key_id = AKIA**************LE
HIGH     | aws-secret-key     | tests/fixtures/home/alice/.aws/credentials:3 | wJal********************************EY | aws_secret_access_key = wJal********************************EY
HIGH     | mysql-cli-password | tests/fixtures/home/alice/.bash_history:2    | Fake*****w!                            | mysql -u root -pFake*****w! appdb
HIGH     | github-token       | tests/fixtures/home/alice/.bash_history:5    | ghp_********************************qr | export GITHUB_TOKEN=ghp_********************************qr
HIGH     | private-key        | tests/fixtures/home/alice/.ssh/id_rsa:1      | PRIVATE KEY (RSA, 2048-bit)            | -----BEGIN RSA PRIVATE KEY-----
HIGH     | connection-string  | tests/fixtures/opt/app/.env:3                | Fake******77                           | DATABASE_URL=postgres://app:Fake******77@db.internal:5432/app
MED      | keepass-db         | tests/fixtures/home/alice/passwords.kdbx     | [file exists]                          |
MED      | generic-secret     | tests/fixtures/opt/app/.env:2                | Fk9#******pZ                           | DB_PASSWORD=Fk9#******pZ
LOW      | generic-secret     | tests/fixtures/opt/app/.env:6                | summ****24                             | SMTP_PASSWORD=summ****24
...

Scanned 9 files in 0.01s (skipped: 1 binary, 0 too large, 0 by type; 0 permission denied, 0 other errors)
Findings: 9 high, 4 med, 1 low
```

(Output trimmed. On narrow terminals the banner shrinks to fit, and `--no-banner` or `-q`
turns it off.)

### Common recipes

```sh
# scan the default locations
sudo python3 credsweep.py

# scan specific places
python3 credsweep.py /var/www ~/projects /mnt/backup

# only the important stuff
python3 credsweep.py --min-severity high

# Markdown table for a pentest report
python3 credsweep.py /var/www -o md > findings.md

# JSON for scripting (stdout is a JSON array; -q keeps the summary off stderr)
python3 credsweep.py -o json -q > findings.json
python3 credsweep.py -o json -q | jq '.[] | select(.severity == "high") | "\(.path):\(.line) \(.rule_id)"'
python3 credsweep.py -o json -q | jq 'group_by(.rule_id) | map({rule: .[0].rule_id, count: length})'

# skip noisy places
python3 credsweep.py / --exclude '/usr/*' --exclude '*.log' --exclude 'testdata'

# big config dumps: raise the size limit (MB)
python3 credsweep.py /srv --max-size 50

# fewer low-confidence generic hits
python3 credsweep.py --entropy 4.0

# go easy on a slow or fragile box
python3 credsweep.py --threads 2

# self-audit a repo before pushing
python3 credsweep.py . --exclude '.venv' --min-severity med
```

### See the actual secrets (`--raw`)

```sh
python3 credsweep.py /opt/app --raw
```

`--raw` prints values unmasked and writes a red warning to stderr first, and the banner
switches to `RAW MODE`. Only use it when you need the actual value (to check it's real
during an authorized test, say), and don't paste that output anywhere. Private key bodies
are never printed, even with `--raw`.

### Options

| Option | Default | |
|---|---|---|
| `PATH ...` | default locations | files or directories to scan |
| `-o, --output {table,json,md}` | `table` | `json` is an array with stable keys, for `jq`; `md` is a Markdown table |
| `--raw` | off | print unmasked values (warns on stderr) |
| `--min-severity {low,med,high}` | `low` | hide findings below this |
| `--include-hidden` / `--no-hidden` | include | `--no-hidden` still scans known credential dotfiles (`.env`, `.aws/`, histories, ...) |
| `--max-size MB` | `5` | skip larger files |
| `--exclude GLOB` | | matched against the full path and the basename; repeatable |
| `--threads N` | CPU count | worker threads |
| `--entropy BITS` | `3.5` | generic findings below this are `low` |
| `--follow-symlinks` | off | follow symlinks (loop-safe) |
| `--no-color` | | colors are also off when the output isn't a TTY or `NO_COLOR` is set |
| `--no-banner` | | skip the ASCII banner (it's only shown when stderr is a terminal anyway) |
| `-q, --quiet` | | findings only: no banner, progress or summary |
| `--version` | | print the version and exit |
| `-h, --help` | | show help |

### Output formats

- **table** (default): `SEVERITY | RULE | FILE:LINE | MASKED VALUE | CONTEXT`, sorted by
  severity and then path, with columns cut to fit the terminal. A summary follows.
- **json**: one object per finding, always with the same keys in the same order:

  ```json
  {
    "severity": "high",
    "rule_id": "aws-access-key",
    "rule": "AWS access key ID",
    "path": "tests/fixtures/home/alice/.aws/credentials",
    "line": 2,
    "value": "AKIA**************LE",
    "context": "aws_access_key_id = AKIA**************LE",
    "entropy": 3.68,
    "masked": true
  }
  ```

  `masked` is `false` only with `--raw`. `line` is `null` for findings reported by
  filename alone (for example `*.kdbx`). The summary goes to stderr, so stdout is
  always valid JSON.
- **md**: a Markdown table you can paste into a report, followed by the summary in a
  code block.

### Severity

| Level | Meaning |
|---|---|
| `high` | vendor-format token, private key, connection string with a password, or password on a command line: almost certainly real |
| `med` | strong signal but needs a look: generic `password = ...` with a random-looking value, JWTs, encrypted keys, credential stores like `.kdbx` |
| `low` | generic match with a low-entropy value (`summer2024`): often a weak real password, sometimes noise |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | scan finished (whether or not anything was found) |
| `2` | bad arguments, or none of the given paths exist |
| `130` | interrupted with Ctrl-C |

## What it looks at

Every non-binary file up to `--max-size` under the given paths. It skips `/proc`, `/sys`,
`/dev`, `/run`, `node_modules`, `.git/objects`, virtualenvs, `site-packages`,
`__pycache__`, symlinks (unless `--follow-symlinks`), FIFOs and devices, and files whose
first 8 KB contain a null byte.

Known credential files are always scanned, even with `--no-hidden` and even when their
extension would normally be skipped: shell and DB-client histories, `.env*`, `*.conf/ini/yaml/json/...`,
`wp-config.php`, `settings.py`, `web.config`, `.aws/`, `.docker/config.json`, `.kube/`,
`.git-credentials`, `.netrc`, `.pgpass`, `.my.cnf`, SSH keys, `*.pem/*.key/*.ppk`, and
backups (`*.bak`, `*.old`, `*.orig`, `*~`, `*.save`, and vim `*.swp`, which are scanned
despite being binary). UTF-16 files (common for Windows configs) are decoded.

## Rules

| Rule | Detects | Severity |
|---|---|---|
| `private-key` | PEM private keys (RSA/EC/DSA/OpenSSH/PKCS#8/PGP), with type and size | high (med if encrypted) |
| `putty-key` | PuTTY `.ppk` keys | high (med if encrypted) |
| `aws-access-key` | `AKIA…` / `ASIA…` key IDs | high |
| `aws-secret-key` | `aws_secret_access_key = …` | high |
| `aws-secret-near-key` | unlabeled 40-char secret within 3 lines of AWS context | high |
| `github-token`, `github-pat` | `ghp_/gho_/ghu_/ghs_/ghr_…`, `github_pat_…` | high |
| `gitlab-pat` | `glpat-…` | high |
| `slack-token`, `slack-webhook` | `xox[abeprs]-…`, `hooks.slack.com/…` | high / med |
| `discord-bot-token`, `discord-webhook` | bot tokens (near discord/bot/token context), webhook URLs | high / med |
| `stripe-secret` | `sk_live_…`, `rk_live_…` | high |
| `google-api-key`, `gcp-service-account` | `AIza…`, service account JSON | high |
| `openai-key`, `anthropic-key`, `sendgrid-key`, `npm-token` | vendor key formats | high |
| `npmrc-auth` | `_auth`/`_authToken` in `.npmrc` | high |
| `jwt` | `eyJ….eyJ….…` | med |
| `connection-string` | `mysql/postgres/mongodb(+srv)/redis/amqp/mssql/ldap/ftp/smtp://user:pass@host` | high |
| `url-credentials` | `https://user:pass@host` (e.g. `.git-credentials`) | high |
| `basic-auth-header`, `bearer-token` | `Authorization: Basic …`, `Bearer …` | high / med |
| `mysql-cli-password`, `sshpass`, `curl-basic-auth`, `smb-user-password`, `sudo-stdin-password` | passwords on command lines (history files, scripts) | high |
| `sql-identified-by`, `sql-password-literal` | `CREATE USER … IDENTIFIED BY '…'`, `PASSWORD '…'` | high / med |
| `cli-password-flag` | `--password=…` and friends | med |
| `docker-auth`, `netrc-password`, `pgpass-entry` | `.docker/config.json`, `.netrc`, `.pgpass` | high |
| `unix-password-hash` | crypt hashes in shadow/htpasswd format | high |
| `php-define-secret`, `xml-secret`, `generic-secret` | `define('DB_PASSWORD', …)`, `<password>…</password>`, `password = …` and similar | med, or low if entropy < `--entropy` |
| `keepass-db`, `keystore`, `gcloud-credential-db` | `*.kdbx`, `*.p12/pfx/jks`, gcloud `credentials.db` (reported by filename only, never read) | med / med / high |

**Generic rules** (`password=`, `secret:`, `api_key=`, ...) skip placeholders (`changeme`,
`your_api_key`, `${VAR}`, `<...>`, `****`, ...), variable references, paths, URLs, regex
patterns, prose, and unquoted values in source code (`password = get_password()` is code,
not a secret). Low-entropy values such as `summer2024` are still reported, as `low`,
because weak real passwords are exactly what you want to find.

## Masking

- Keep the first 4 and last 2 characters: `ghp_********************************qr` (at most 32 `*`).
- Values of 8 characters or fewer show only their length: `[8 chars]`.
- Private keys show only a description: `PRIVATE KEY (OPENSSH Ed25519, 256-bit, encrypted)`.
  The key body is never printed, not even with `--raw`.
- Masking applies to the context column too, including other secrets on the same line,
  and to every output format. Control characters are stripped so a hostile file can't
  inject terminal escape sequences.

## Development

```sh
pip install pytest ruff black
pytest -q
ruff check . && black --check .
```

`tests/fixtures/` contains **only obviously fake secrets** (AWS's documented example key,
tokens containing `FAKE`, a synthetic non-functional RSA structure). Never commit a real
credential, even an expired one. Vendor-format tokens in `tests/test_rules.py` are built
from string pieces so repository secret scanners don't flag them.

## License

MIT. See [LICENSE](LICENSE).
