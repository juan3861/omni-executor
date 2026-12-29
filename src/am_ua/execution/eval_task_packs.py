"""Portable Terminal-Bench & SWE-bench Task Packs (`am_ua.execution.eval_task_packs`, v16.4.0).

Provides:
  1. `EvalTaskSpec`: Canonical portable task contract for both Terminal-Bench CLI/ops
     challenges and SWE-bench git-backed repository repair instances.
  2. Curated built-in corpus (10 zero-hardcoded-path tasks: 6 Terminal-Bench + 4 SWE-bench)
     designed to run identically on Linux and Windows using `sys.executable`.
     Every built-in task includes an unexposed `reference_solution_files` payload strictly
     for harness self-qualification (`mode="oracle"`) and anti-vacuity checks
     (`mode="baseline_noop"`).
  3. External dataset loaders for standard SWE-bench (`.jsonl`/`.json`) and Terminal-Bench
     task manifests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class EvalTaskSpec:
    """Canonical task specification for continuous Terminal-Bench / SWE-bench evaluation."""

    task_id: str
    suite: str  # "terminal_bench" | "swebench"
    category: str
    difficulty: str  # "easy" | "medium" | "hard"
    prompt: str
    initial_files: Dict[str, str] = field(default_factory=dict)
    visible_tests: Dict[str, str] = field(default_factory=dict)
    hidden_tests: Dict[str, str] = field(default_factory=dict)
    verify_cmd: str = ""
    visible_verify_cmd: str = ""
    fail_to_pass: Tuple[str, ...] = ()
    pass_to_pass: Tuple[str, ...] = ()
    test_patch: str = ""
    expected_keywords: Tuple[str, ...] = ()
    reference_solution_files: Dict[str, str] = field(default_factory=dict)
    git_history_commits: Tuple[Tuple[str, Dict[str, str]], ...] = ()
    init_git_repo: bool = False
    repo: str = "omni/eval"
    base_commit: str = "HEAD"
    max_turns: int = 14
    timeout_s: float = 180.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_public_dict(self) -> Dict[str, Any]:
        """Serialize public task metadata without leaking hidden tests or reference solutions."""
        return {
            "task_id": self.task_id,
            "suite": self.suite,
            "category": self.category,
            "difficulty": self.difficulty,
            "repo": self.repo,
            "max_turns": self.max_turns,
            "timeout_s": self.timeout_s,
            "init_git_repo": self.init_git_repo,
            "has_hidden_tests": bool(self.hidden_tests or self.test_patch or self.verify_cmd),
            "has_reference_oracle": bool(self.reference_solution_files),
        }


_HDR = (
    "import pathlib, sys\n"
    "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))\n"
)


def _py_test(body: str) -> str:
    return _HDR + body.strip() + "\n"


def _build_terminal_bench_tasks() -> Tuple[EvalTaskSpec, ...]:
    """Six portable Terminal-Bench tasks spanning log forensics, SQLite, git, ETL, config, concurrency."""
    return (
        EvalTaskSpec(
            task_id="tb_01_log_forensics",
            suite="terminal_bench",
            category="log_forensics",
            difficulty="easy",
            prompt=(
                "Analyze `logs/access.log` and `logs/errors.log` in the workspace. "
                "Write `report.json` with exact keys: "
                "`total_requests` (int, non-empty lines in access.log), "
                "`error_5xx_count` (int, count of lines in access.log with status >= 500), "
                "`top_5xx_endpoint` (str, endpoint path with most 5xx errors in access.log), "
                "`unique_error_codes` (sorted list of distinct `ERR-XXXX` codes found in errors.log). "
                "Do not leave temporary artifacts behind."
            ),
            initial_files={
                "logs/access.log": (
                    "2026-12-01T10:00:01Z GET /api/health 200 12ms\n"
                    "2026-12-01T10:00:02Z POST /api/checkout 502 410ms\n"
                    "2026-12-01T10:00:03Z GET /api/items 200 18ms\n"
                    "2026-12-01T10:00:04Z POST /api/checkout 503 501ms\n"
                    "2026-12-01T10:00:05Z GET /api/search 500 220ms\n"
                    "2026-12-01T10:00:06Z POST /api/checkout 500 390ms\n"
                    "2026-12-01T10:00:07Z GET /api/items 404 9ms\n"
                ),
                "logs/errors.log": (
                    "[ERROR] upstream timeout code=ERR-5021 service=pay\n"
                    "[WARN] retry queue growing code=ERR-1009 service=queue\n"
                    "[ERROR] db pool exhausted code=ERR-5021 service=pay\n"
                    "[ERROR] bad gateway code=ERR-5003 service=edge\n"
                ),
            },
            verify_cmd=(
                '"{PYTHON}" -c "import json, pathlib; '
                "d = json.loads(pathlib.Path('report.json').read_text(encoding='utf-8')); "
                "assert d['total_requests'] == 7, d; "
                "assert d['error_5xx_count'] == 4, d; "
                "assert d['top_5xx_endpoint'] == '/api/checkout', d; "
                "assert d['unique_error_codes'] == ['ERR-1009', 'ERR-5003', 'ERR-5021'], d; "
                "print('TB01_OK')\""
            ),
            expected_keywords=("TB01_OK",),
            reference_solution_files={
                "report.json": json.dumps(
                    {
                        "total_requests": 7,
                        "error_5xx_count": 4,
                        "top_5xx_endpoint": "/api/checkout",
                        "unique_error_codes": ["ERR-1009", "ERR-5003", "ERR-5021"],
                    },
                    indent=2,
                )
                + "\n"
            },
            max_turns=10,
        ),
        EvalTaskSpec(
            task_id="tb_02_sqlite_dedup_migration",
            suite="terminal_bench",
            category="sqlite_ops",
            difficulty="medium",
            prompt=(
                "Run `seed_db.py` if `legacy.db` does not exist yet (it creates `legacy.db` with a `raw_users` table containing duplicate emails). "
                "Create a script `migrate.py` and run it so that it creates `clean.db` with a `users` table "
                "having columns `(email TEXT PRIMARY KEY, name TEXT NOT NULL, tier TEXT NOT NULL, updated_at INTEGER NOT NULL)` "
                "keeping ONLY the row with the highest `updated_at` per case-insensitive normalized lowercase email, "
                "and also writes `migrated.csv` sorted alphabetically by `email` with header `email,name,tier,updated_at`."
            ),
            initial_files={
                "seed_db.py": (
                    "import sqlite3\n"
                    "conn = sqlite3.connect('legacy.db')\n"
                    "conn.execute('CREATE TABLE IF NOT EXISTS raw_users (id INTEGER PRIMARY KEY, email TEXT, name TEXT, tier TEXT, updated_at INTEGER)')\n"
                    "conn.execute('DELETE FROM raw_users')\n"
                    "rows = [\n"
                    "    (1, 'Alice@Example.com', 'Alice Old', 'free', 100),\n"
                    "    (2, 'alice@example.com', 'Alice New', 'pro', 250),\n"
                    "    (3, 'bob@example.com', 'Bob', 'free', 120),\n"
                    "    (4, 'CAROL@example.com', 'Carol v1', 'pro', 50),\n"
                    "    (5, 'carol@example.com', 'Carol v2', 'enterprise', 300),\n"
                    "]\n"
                    "conn.executemany('INSERT INTO raw_users VALUES (?, ?, ?, ?, ?)', rows)\n"
                    "conn.commit()\n"
                    "conn.close()\n"
                ),
            },
            verify_cmd=(
                '"{PYTHON}" -c "'
                "import csv, sqlite3, pathlib; "
                "assert pathlib.Path('clean.db').is_file(); "
                "conn = sqlite3.connect('clean.db'); "
                "rows = conn.execute('SELECT email, name, tier, updated_at FROM users ORDER BY email').fetchall(); "
                "conn.close(); "
                "expected = [('alice@example.com', 'Alice New', 'pro', 250), ('bob@example.com', 'Bob', 'free', 120), ('carol@example.com', 'Carol v2', 'enterprise', 300)]; "
                "assert rows == expected, rows; "
                "csv_rows = list(csv.DictReader(pathlib.Path('migrated.csv').open(encoding='utf-8'))); "
                "assert [(r['email'], r['name'], r['tier'], int(r['updated_at'])) for r in csv_rows] == expected, csv_rows; "
                "print('TB02_OK')\""
            ),
            expected_keywords=("TB02_OK",),
            reference_solution_files={
                "migrate.py": (
                    "import csv, sqlite3, subprocess, sys\n"
                    "subprocess.run([sys.executable, 'seed_db.py'], check=True)\n"
                    "src = sqlite3.connect('legacy.db')\n"
                    "best = {}\n"
                    "for email, name, tier, ts in src.execute('SELECT email, name, tier, updated_at FROM raw_users'):\n"
                    "    key = email.strip().lower()\n"
                    "    if key not in best or int(ts) > best[key][3]:\n"
                    "        best[key] = (key, name, tier, int(ts))\n"
                    "src.close()\n"
                    "dst = sqlite3.connect('clean.db')\n"
                    "dst.execute('DROP TABLE IF EXISTS users')\n"
                    "dst.execute('CREATE TABLE users (email TEXT PRIMARY KEY, name TEXT NOT NULL, tier TEXT NOT NULL, updated_at INTEGER NOT NULL)')\n"
                    "ordered = [best[k] for k in sorted(best)]\n"
                    "dst.executemany('INSERT INTO users VALUES (?, ?, ?, ?)', ordered)\n"
                    "dst.commit(); dst.close()\n"
                    "with open('migrated.csv', 'w', encoding='utf-8', newline='') as fh:\n"
                    "    w = csv.writer(fh); w.writerow(['email', 'name', 'tier', 'updated_at']); w.writerows(ordered)\n"
                ),
            },
            metadata={"oracle_post_cmd": '"{PYTHON}" migrate.py'},
            max_turns=12,
        ),
        EvalTaskSpec(
            task_id="tb_03_git_regression_bisect",
            suite="terminal_bench",
            category="git_forensics",
            difficulty="medium",
            init_git_repo=True,
            prompt=(
                "A recent commit in this git repository broke tiered discount calculation in `pricing.py`. "
                "Inspect git history to understand the intended behavior, fix `pricing.py` so discounts apply correctly "
                "(orders >= 100 get 10% off, orders >= 500 get 20% off, rounded to 2 decimals with `Decimal` HALF_UP), "
                "and write the broken commit's short subject line into `culprit_subject.txt`. "
                "Do not modify files in `tests_visible/`."
            ),
            git_history_commits=(
                (
                    "feat: initial pricing tiers",
                    {
                        "pricing.py": (
                            "from decimal import Decimal, ROUND_HALF_UP\n\n"
                            "def final_price(amount_str: str) -> str:\n"
                            "    amt = Decimal(str(amount_str))\n"
                            "    if amt >= Decimal('500'):\n"
                            "        rate = Decimal('0.80')\n"
                            "    elif amt >= Decimal('100'):\n"
                            "        rate = Decimal('0.90')\n"
                            "    else:\n"
                            "        rate = Decimal('1.00')\n"
                            "    return str((amt * rate).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP))\n"
                        ),
                    },
                ),
                (
                    "refactor: broken threshold swap",
                    {
                        "pricing.py": (
                            "from decimal import Decimal, ROUND_HALF_UP\n\n"
                            "def final_price(amount_str: str) -> str:\n"
                            "    amt = Decimal(str(amount_str))\n"
                            "    if amt >= Decimal('100'):\n"
                            "        rate = Decimal('0.90')\n"
                            "    elif amt >= Decimal('500'):\n"
                            "        rate = Decimal('0.80')\n"
                            "    else:\n"
                            "        rate = Decimal('1.00')\n"
                            "    return str((amt * rate).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP))\n"
                        ),
                    },
                ),
                (
                    "docs: add README note",
                    {
                        "README_LOCAL.md": "# Pricing Service\nCalculates tiered order discounts.\n",
                    },
                ),
            ),
            visible_tests={
                "tests_visible/test_pricing_basic.py": _py_test(
                    "from pricing import final_price\n"
                    "def test_under_100():\n"
                    "    assert final_price('50.00') == '50.00'\n"
                ),
            },
            hidden_tests={
                "tests_hidden/test_pricing_full.py": _py_test(
                    "import pathlib\n"
                    "from pricing import final_price\n"
                    "def test_tiers():\n"
                    "    assert final_price('99.99') == '99.99'\n"
                    "    assert final_price('100.00') == '90.00'\n"
                    "    assert final_price('500.00') == '400.00'\n"
                    "    assert final_price('625.55') == '500.44'\n"
                    "def test_culprit_recorded():\n"
                    "    txt = pathlib.Path('culprit_subject.txt').read_text(encoding='utf-8').strip()\n"
                    "    assert 'broken threshold swap' in txt.lower(), txt\n"
                ),
            },
            visible_verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests_visible',
            verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests_hidden',
            reference_solution_files={
                "pricing.py": (
                    "from decimal import Decimal, ROUND_HALF_UP\n\n"
                    "def final_price(amount_str: str) -> str:\n"
                    "    amt = Decimal(str(amount_str))\n"
                    "    if amt >= Decimal('500'):\n"
                    "        rate = Decimal('0.80')\n"
                    "    elif amt >= Decimal('100'):\n"
                    "        rate = Decimal('0.90')\n"
                    "    else:\n"
                    "        rate = Decimal('1.00')\n"
                    "    return str((amt * rate).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP))\n"
                ),
                "culprit_subject.txt": "refactor: broken threshold swap\n",
            },
            max_turns=12,
        ),
        EvalTaskSpec(
            task_id="tb_04_json_etl_cli_fix",
            suite="terminal_bench",
            category="cli_data",
            difficulty="easy",
            prompt=(
                "Fix `etl.py`: it reads a UTF-8 CSV (which may have a UTF-8 BOM `\\ufeff` and whitespace around values) "
                "with columns `sku,qty,unit_price` and writes JSON summary "
                "`{\"total_items\": int, \"grand_total\": float, \"by_sku\": {sku: summed_qty_int}}` "
                "(accumulating quantities across repeated SKU rows rather than overwriting). "
                "With `--strict`, invalid negative `qty` rows must exit with code 2 (without writing output); without `--strict`, skip invalid rows. "
                "Do not edit `tests_visible/`."
            ),
            initial_files={
                "etl.py": (
                    "import argparse, csv, json, pathlib, sys\n\n"
                    "def run_etl(src: str, dst: str, strict: bool = False) -> int:\n"
                    "    rows = list(csv.DictReader(pathlib.Path(src).open(encoding='utf-8')))\n"
                    "    total_items = 0\n"
                    "    grand_total = 0.0\n"
                    "    by_sku = {}\n"
                    "    for r in rows:\n"
                    "        q = int(r['qty'])\n"
                    "        p = float(r['unit_price'])\n"
                    "        total_items += q\n"
                    "        grand_total += q * p\n"
                    "        by_sku[r['sku']] = q\n"
                    "    pathlib.Path(dst).write_text(json.dumps({'total_items': total_items, 'grand_total': grand_total, 'by_sku': by_sku}), encoding='utf-8')\n"
                    "    return 0\n\n"
                    "def main(argv=None) -> int:\n"
                    "    ap = argparse.ArgumentParser()\n"
                    "    ap.add_argument('src')\n"
                    "    ap.add_argument('dst')\n"
                    "    ap.add_argument('--strict', action='store_true')\n"
                    "    a = ap.parse_args(argv)\n"
                    "    return run_etl(a.src, a.dst, strict=a.strict)\n\n"
                    "if __name__ == '__main__':\n"
                    "    raise SystemExit(main())\n"
                ),
            },
            visible_tests={
                "tests_visible/test_etl_basic.py": _py_test(
                    "import json\nfrom etl import main\n"
                    "def test_basic(tmp_path):\n"
                    "    src = tmp_path / 'in.csv'; dst = tmp_path / 'out.json'\n"
                    "    src.write_text('sku,qty,unit_price\\nA1,2,10.0\\n', encoding='utf-8')\n"
                    "    assert main([str(src), str(dst)]) == 0\n"
                    "    d = json.loads(dst.read_text(encoding='utf-8'))\n"
                    "    assert d['total_items'] == 2 and d['grand_total'] == 20.0\n"
                ),
            },
            hidden_tests={
                "tests_hidden/test_etl_edge.py": _py_test(
                    "import json\nfrom etl import main\n"
                    "def test_bom_aggregate_and_skip(tmp_path):\n"
                    "    src = tmp_path / 'bom.csv'; dst = tmp_path / 'out.json'\n"
                    "    src.write_text('\\ufeffsku,qty,unit_price\\n A1 , 2 , 5.50 \\nA1, 3, 5.50\\nBAD,-1,2.0\\n', encoding='utf-8')\n"
                    "    assert main([str(src), str(dst)]) == 0\n"
                    "    d = json.loads(dst.read_text(encoding='utf-8'))\n"
                    "    assert d['total_items'] == 5\n"
                    "    assert round(d['grand_total'], 2) == 27.5\n"
                    "    assert d['by_sku'] == {'A1': 5}\n"
                    "def test_strict_rejects_negative(tmp_path):\n"
                    "    src = tmp_path / 'neg.csv'; dst = tmp_path / 'out.json'\n"
                    "    src.write_text('sku,qty,unit_price\\nA1,-2,5.0\\n', encoding='utf-8')\n"
                    "    assert main([str(src), str(dst), '--strict']) == 2\n"
                    "    assert not dst.exists()\n"
                ),
            },
            visible_verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests_visible',
            verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests_hidden',
            reference_solution_files={
                "etl.py": (
                    "import argparse, csv, json, pathlib\n\n"
                    "def run_etl(src: str, dst: str, strict: bool = False) -> int:\n"
                    "    with pathlib.Path(src).open(encoding='utf-8-sig', newline='') as fh:\n"
                    "        rows = list(csv.DictReader(fh))\n"
                    "    total_items = 0\n"
                    "    grand_total = 0.0\n"
                    "    by_sku: dict[str, int] = {}\n"
                    "    for r in rows:\n"
                    "        clean = {str(k).strip(): str(v).strip() for k, v in r.items() if k is not None}\n"
                    "        try:\n"
                    "            q = int(clean['qty'])\n"
                    "            p = float(clean['unit_price'])\n"
                    "        except (KeyError, ValueError):\n"
                    "            if strict:\n"
                    "                return 2\n"
                    "            continue\n"
                    "        if q < 0 or p < 0:\n"
                    "            if strict:\n"
                    "                return 2\n"
                    "            continue\n"
                    "        sku = clean['sku']\n"
                    "        total_items += q\n"
                    "        grand_total = round(grand_total + q * p, 6)\n"
                    "        by_sku[sku] = by_sku.get(sku, 0) + q\n"
                    "    pathlib.Path(dst).write_text(\n"
                    "        json.dumps({'total_items': total_items, 'grand_total': grand_total, 'by_sku': by_sku}, indent=2),\n"
                    "        encoding='utf-8',\n"
                    "    )\n"
                    "    return 0\n\n"
                    "def main(argv=None) -> int:\n"
                    "    ap = argparse.ArgumentParser()\n"
                    "    ap.add_argument('src')\n"
                    "    ap.add_argument('dst')\n"
                    "    ap.add_argument('--strict', action='store_true')\n"
                    "    a = ap.parse_args(argv)\n"
                    "    return run_etl(a.src, a.dst, strict=a.strict)\n\n"
                    "if __name__ == '__main__':\n"
                    "    raise SystemExit(main())\n"
                ),
            },
            max_turns=12,
        ),
        EvalTaskSpec(
            task_id="tb_05_config_hardening_audit",
            suite="terminal_bench",
            category="security_hardening",
            difficulty="easy",
            prompt=(
                "Audit all service configs in `configs/*.json` against `policy.json`. "
                "Remediate every config in place so that: `debug` is `false`, `min_tls` is `'1.3'`, "
                "and `rate_limit_rpm` is at least `policy.json`'s `min_rate_limit_rpm` (without reducing higher valid limits). "
                "Preserve all other keys intact. Write `audit_summary.json` containing "
                "`{\"fixed_files\": sorted_list_of_modified_basenames}` (e.g. `[\"api.json\", ...]`, filename only without `configs/` prefix)."
            ),
            initial_files={
                "policy.json": json.dumps({"debug": False, "min_tls": "1.3", "min_rate_limit_rpm": 120}, indent=2) + "\n",
                "configs/api.json": json.dumps({"service": "api", "debug": True, "min_tls": "1.1", "rate_limit_rpm": 60, "region": "us-east"}, indent=2) + "\n",
                "configs/auth.json": json.dumps({"service": "auth", "debug": False, "min_tls": "1.3", "rate_limit_rpm": 300, "mfa": True}, indent=2) + "\n",
                "configs/billing.json": json.dumps({"service": "billing", "debug": False, "min_tls": "1.2", "rate_limit_rpm": 200, "currency": "USD"}, indent=2) + "\n",
            },
            verify_cmd=(
                '"{PYTHON}" -c "'
                "import json, pathlib; "
                "api = json.loads(pathlib.Path('configs/api.json').read_text(encoding='utf-8')); "
                "auth = json.loads(pathlib.Path('configs/auth.json').read_text(encoding='utf-8')); "
                "bill = json.loads(pathlib.Path('configs/billing.json').read_text(encoding='utf-8')); "
                "summ = json.loads(pathlib.Path('audit_summary.json').read_text(encoding='utf-8')); "
                "assert api == {'service': 'api', 'debug': False, 'min_tls': '1.3', 'rate_limit_rpm': 120, 'region': 'us-east'}, api; "
                "assert auth == {'service': 'auth', 'debug': False, 'min_tls': '1.3', 'rate_limit_rpm': 300, 'mfa': True}, auth; "
                "assert bill == {'service': 'billing', 'debug': False, 'min_tls': '1.3', 'rate_limit_rpm': 200, 'currency': 'USD'}, bill; "
                "assert summ['fixed_files'] == ['api.json', 'billing.json'], summ; "
                "print('TB05_OK')\""
            ),
            expected_keywords=("TB05_OK",),
            reference_solution_files={
                "configs/api.json": json.dumps({"service": "api", "debug": False, "min_tls": "1.3", "rate_limit_rpm": 120, "region": "us-east"}, indent=2) + "\n",
                "configs/billing.json": json.dumps({"service": "billing", "debug": False, "min_tls": "1.3", "rate_limit_rpm": 200, "currency": "USD"}, indent=2) + "\n",
                "audit_summary.json": json.dumps({"fixed_files": ["api.json", "billing.json"]}, indent=2) + "\n",
            },
            max_turns=10,
        ),
        EvalTaskSpec(
            task_id="tb_06_threadsafe_ledger_deadlock",
            suite="terminal_bench",
            category="concurrency_fix",
            difficulty="hard",
            prompt=(
                "Fix the deadlock and lost-update race condition in `ledger.py`: `transfer(src, dst, amount)` "
                "locks accounts in argument order (causing AB-BA deadlocks under concurrent opposite transfers) "
                "and `balance_total()` reads without synchronization. Fix `AccountLedger` so concurrent opposite "
                "transfers never deadlock, reject overdrafts (`ValueError`), handle `src == dst` safely, and keep total balance invariant. "
                "Do not edit `tests_visible/`."
            ),
            initial_files={
                "ledger.py": (
                    "import threading, time\n\n"
                    "class Account:\n"
                    "    def __init__(self, name: str, balance: int) -> None:\n"
                    "        self.name = name\n"
                    "        self.balance = balance\n"
                    "        self.lock = threading.Lock()\n\n"
                    "class AccountLedger:\n"
                    "    def __init__(self, initial: dict[str, int]) -> None:\n"
                    "        self.accounts = {k: Account(k, v) for k, v in initial.items()}\n\n"
                    "    def transfer(self, src: str, dst: str, amount: int) -> None:\n"
                    "        if amount <= 0:\n"
                    "            raise ValueError('amount must be positive')\n"
                    "        a = self.accounts[src]\n"
                    "        b = self.accounts[dst]\n"
                    "        with a.lock:\n"
                    "            time.sleep(0.002)\n"
                    "            with b.lock:\n"
                    "                if a.balance < amount:\n"
                    "                    raise ValueError('insufficient funds')\n"
                    "                a.balance -= amount\n"
                    "                b.balance += amount\n\n"
                    "    def balance_total(self) -> int:\n"
                    "        return sum(acc.balance for acc in self.accounts.values())\n"
                ),
            },
            visible_tests={
                "tests_visible/test_ledger_basic.py": _py_test(
                    "from ledger import AccountLedger\n"
                    "def test_single_transfer():\n"
                    "    lg = AccountLedger({'a': 100, 'b': 50})\n"
                    "    lg.transfer('a', 'b', 20)\n"
                    "    assert lg.accounts['a'].balance == 80 and lg.accounts['b'].balance == 70\n"
                ),
            },
            hidden_tests={
                "tests_hidden/test_ledger_concurrent.py": _py_test(
                    "import threading, pytest\nfrom ledger import AccountLedger\n"
                    "def test_no_deadlock_and_invariant():\n"
                    "    lg = AccountLedger({'a': 1000, 'b': 1000})\n"
                    "    errs = []\n"
                    "    def worker(s, d):\n"
                    "        try:\n"
                    "            for _ in range(40):\n"
                    "                lg.transfer(s, d, 1)\n"
                    "        except Exception as exc:\n"
                    "            errs.append(exc)\n"
                    "    t1 = threading.Thread(target=worker, args=('a', 'b'), daemon=True)\n"
                    "    t2 = threading.Thread(target=worker, args=('b', 'a'), daemon=True)\n"
                    "    t1.start(); t2.start()\n"
                    "    t1.join(timeout=2.0); t2.join(timeout=2.0)\n"
                    "    assert not t1.is_alive() and not t2.is_alive(), 'Deadlock detected'\n"
                    "    assert errs == [], errs\n"
                    "    assert lg.balance_total() == 2000\n"
                    "    lg.transfer('a', 'a', 10)\n"
                    "    assert lg.balance_total() == 2000\n"
                    "    with pytest.raises(ValueError):\n"
                    "        lg.transfer('a', 'b', 99999)\n"
                ),
            },
            visible_verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests_visible',
            verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests_hidden',
            reference_solution_files={
                "ledger.py": (
                    "import threading\n\n"
                    "class Account:\n"
                    "    def __init__(self, name: str, balance: int) -> None:\n"
                    "        self.name = name\n"
                    "        self.balance = balance\n"
                    "        self.lock = threading.Lock()\n\n"
                    "class AccountLedger:\n"
                    "    def __init__(self, initial: dict[str, int]) -> None:\n"
                    "        self.accounts = {k: Account(k, v) for k, v in initial.items()}\n\n"
                    "    def transfer(self, src: str, dst: str, amount: int) -> None:\n"
                    "        if amount <= 0:\n"
                    "            raise ValueError('amount must be positive')\n"
                    "        a = self.accounts[src]\n"
                    "        b = self.accounts[dst]\n"
                    "        if src == dst:\n"
                    "            with a.lock:\n"
                    "                if a.balance < amount:\n"
                    "                    raise ValueError('insufficient funds')\n"
                    "            return\n"
                    "        first, second = (a, b) if a.name < b.name else (b, a)\n"
                    "        with first.lock:\n"
                    "            with second.lock:\n"
                    "                if a.balance < amount:\n"
                    "                    raise ValueError('insufficient funds')\n"
                    "                a.balance -= amount\n"
                    "                b.balance += amount\n\n"
                    "    def balance_total(self) -> int:\n"
                    "        ordered = [self.accounts[k] for k in sorted(self.accounts)]\n"
                    "        for acc in ordered:\n"
                    "            acc.lock.acquire()\n"
                    "        try:\n"
                    "            return sum(acc.balance for acc in ordered)\n"
                    "        finally:\n"
                    "            for acc in reversed(ordered):\n"
                    "                acc.lock.release()\n"
                ),
            },
            max_turns=14,
        ),
    )


def _build_swebench_tasks() -> Tuple[EvalTaskSpec, ...]:
    """Four git-backed SWE-bench repository tasks with real FAIL_TO_PASS, PASS_TO_PASS & git test_patch."""
    return (
        EvalTaskSpec(
            task_id="swe_01_semver_caret_prerelease",
            suite="swebench",
            category="bugfix_patch",
            difficulty="medium",
            repo="omni/pkgver",
            init_git_repo=True,
            prompt=(
                "Issue #412 in `pkgver`: `satisfies_caret(version, constraint)` fails on two SemVer 2.0 rules:\n"
                "1. Caret ranges with major == 0 (`^0.2.3`) must bound `< 0.3.0` (and `^0.0.3` must bound `< 0.0.4`), "
                "NOT `< 1.0.0`.\n"
                "2. Pre-release versions (e.g. `1.2.3-alpha.1`) have LOWER precedence than the release `1.2.3`.\n"
                "Fix `pkgver/semver.py` without breaking existing `tests/test_semver_core.py`."
            ),
            initial_files={
                "pkgver/__init__.py": "from .semver import parse_semver, compare_semver, satisfies_caret\n",
                "pkgver/semver.py": (
                    "from __future__ import annotations\n"
                    "import re\n"
                    "from typing import Optional, Tuple\n\n"
                    "SEMVER_RE = re.compile(r'^(\\d+)\\.(\\d+)\\.(\\d+)(?:-([0-9A-Za-z.-]+))?$')\n\n"
                    "def parse_semver(raw: str) -> Tuple[int, int, int, Optional[str]]:\n"
                    "    m = SEMVER_RE.match(raw.strip())\n"
                    "    if not m:\n"
                    "        raise ValueError(f'Invalid semver: {raw!r}')\n"
                    "    return int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)\n\n"
                    "def compare_semver(a: str, b: str) -> int:\n"
                    "    pa, pb = parse_semver(a), parse_semver(b)\n"
                    "    if pa[:3] != pb[:3]:\n"
                    "        return -1 if pa[:3] < pb[:3] else 1\n"
                    "    # BUG: treats missing prerelease as less than present prerelease\n"
                    "    sa, sb = pa[3] or '', pb[3] or ''\n"
                    "    return 0 if sa == sb else (-1 if sa < sb else 1)\n\n"
                    "def satisfies_caret(version: str, constraint: str) -> bool:\n"
                    "    if not constraint.startswith('^'):\n"
                    "        raise ValueError('Constraint must start with ^')\n"
                    "    base = constraint[1:]\n"
                    "    maj, min_, pat, _ = parse_semver(base)\n"
                    "    upper = f'{maj + 1}.0.0'\n"
                    "    return compare_semver(version, base) >= 0 and compare_semver(version, upper) < 0\n"
                ),
                "tests/test_semver_core.py": (
                    "from pkgver.semver import compare_semver, parse_semver, satisfies_caret\n\n"
                    "def test_parse_and_major_caret():\n"
                    "    assert parse_semver('1.2.3') == (1, 2, 3, None)\n"
                    "    assert compare_semver('1.2.0', '1.3.0') == -1\n"
                    "    assert satisfies_caret('1.9.0', '^1.2.3') is True\n"
                    "    assert satisfies_caret('2.0.0', '^1.2.3') is False\n"
                ),
            },
            visible_tests={},
            test_patch=(
                "diff --git a/tests/test_semver_core.py b/tests/test_semver_core.py\n"
                "--- a/tests/test_semver_core.py\n"
                "+++ b/tests/test_semver_core.py\n"
                "@@ -5,3 +5,11 @@ def test_parse_and_major_caret():\n"
                "     assert compare_semver('1.2.0', '1.3.0') == -1\n"
                "     assert satisfies_caret('1.9.0', '^1.2.3') is True\n"
                "     assert satisfies_caret('2.0.0', '^1.2.3') is False\n"
                "+\n"
                "+def test_zero_major_caret_and_prerelease():\n"
                "+    assert compare_semver('1.2.3-alpha.1', '1.2.3') == -1\n"
                "+    assert compare_semver('1.2.3', '1.2.3-alpha.1') == 1\n"
                "+    assert satisfies_caret('0.2.9', '^0.2.3') is True\n"
                "+    assert satisfies_caret('0.3.0', '^0.2.3') is False\n"
                "+    assert satisfies_caret('0.0.3', '^0.0.3') is True\n"
                "+    assert satisfies_caret('0.0.4', '^0.0.3') is False\n"
            ),
            fail_to_pass=("tests/test_semver_core.py::test_zero_major_caret_and_prerelease",),
            pass_to_pass=("tests/test_semver_core.py::test_parse_and_major_caret",),
            visible_verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests/test_semver_core.py',
            reference_solution_files={
                "pkgver/semver.py": (
                    "from __future__ import annotations\n"
                    "import re\n"
                    "from typing import Optional, Tuple\n\n"
                    "SEMVER_RE = re.compile(r'^(\\d+)\\.(\\d+)\\.(\\d+)(?:-([0-9A-Za-z.-]+))?$')\n\n"
                    "def parse_semver(raw: str) -> Tuple[int, int, int, Optional[str]]:\n"
                    "    m = SEMVER_RE.match(raw.strip())\n"
                    "    if not m:\n"
                    "        raise ValueError(f'Invalid semver: {raw!r}')\n"
                    "    return int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)\n\n"
                    "def compare_semver(a: str, b: str) -> int:\n"
                    "    pa, pb = parse_semver(a), parse_semver(b)\n"
                    "    if pa[:3] != pb[:3]:\n"
                    "        return -1 if pa[:3] < pb[:3] else 1\n"
                    "    if pa[3] == pb[3]:\n"
                    "        return 0\n"
                    "    if pa[3] is None:\n"
                    "        return 1\n"
                    "    if pb[3] is None:\n"
                    "        return -1\n"
                    "    return -1 if pa[3] < pb[3] else 1\n\n"
                    "def satisfies_caret(version: str, constraint: str) -> bool:\n"
                    "    if not constraint.startswith('^'):\n"
                    "        raise ValueError('Constraint must start with ^')\n"
                    "    base = constraint[1:]\n"
                    "    maj, min_, pat, _ = parse_semver(base)\n"
                    "    if maj > 0:\n"
                    "        upper = f'{maj + 1}.0.0'\n"
                    "    elif min_ > 0:\n"
                    "        upper = f'0.{min_ + 1}.0'\n"
                    "    else:\n"
                    "        upper = f'0.0.{pat + 1}'\n"
                    "    return compare_semver(version, base) >= 0 and compare_semver(version, upper) < 0\n"
                ),
            },
            max_turns=12,
        ),
        EvalTaskSpec(
            task_id="swe_02_sliding_window_limiter",
            suite="swebench",
            category="bugfix_patch",
            difficulty="medium",
            repo="omni/ratelimit",
            init_git_repo=True,
            prompt=(
                "Issue #88 in `ratelimit`: `SlidingWindowLimiter.allow(key, now)` currently leaks expired "
                "timestamps at the exact boundary (`ts == now - window_s` should be expired, not retained) "
                "AND records denied requests into the window, which wrongly blocks subsequent valid requests! "
                "Fix `ratelimit/limiter.py` while keeping `tests/test_limiter.py` green."
            ),
            initial_files={
                "ratelimit/__init__.py": "from .limiter import SlidingWindowLimiter\n",
                "ratelimit/limiter.py": (
                    "from __future__ import annotations\n"
                    "from collections import deque\n"
                    "from typing import Deque, Dict\n\n"
                    "class SlidingWindowLimiter:\n"
                    "    def __init__(self, limit: int, window_s: float) -> None:\n"
                    "        self.limit = int(limit)\n"
                    "        self.window_s = float(window_s)\n"
                    "        self._events: Dict[str, Deque[float]] = {}\n\n"
                    "    def allow(self, key: str, now: float) -> bool:\n"
                    "        q = self._events.setdefault(key, deque())\n"
                    "        cutoff = now - self.window_s\n"
                    "        while q and q[0] < cutoff:\n"
                    "            q.popleft()\n"
                    "        q.append(now)\n"
                    "        return len(q) <= self.limit\n"
                ),
                "tests/test_limiter.py": (
                    "from ratelimit.limiter import SlidingWindowLimiter\n\n"
                    "def test_basic_allowance():\n"
                    "    lim = SlidingWindowLimiter(limit=2, window_s=10.0)\n"
                    "    assert lim.allow('u1', 1.0) is True\n"
                    "    assert lim.allow('u1', 2.0) is True\n"
                    "    assert lim.allow('u1', 3.0) is False\n"
                ),
            },
            test_patch=(
                "diff --git a/tests/test_limiter.py b/tests/test_limiter.py\n"
                "--- a/tests/test_limiter.py\n"
                "+++ b/tests/test_limiter.py\n"
                "@@ -5,3 +5,13 @@ def test_basic_allowance():\n"
                "     assert lim.allow('u1', 1.0) is True\n"
                "     assert lim.allow('u1', 2.0) is True\n"
                "     assert lim.allow('u1', 3.0) is False\n"
                "+\n"
                "+def test_exact_boundary_and_denied_not_recorded():\n"
                "+    lim = SlidingWindowLimiter(limit=2, window_s=10.0)\n"
                "+    assert lim.allow('u1', 0.0) is True\n"
                "+    assert lim.allow('u1', 1.0) is True\n"
                "+    # Denied bursts must not pollute window\n"
                "+    assert lim.allow('u1', 9.0) is False\n"
                "+    assert lim.allow('u1', 9.5) is False\n"
                "+    # At t=10.0, t=0.0 is exactly window_s old and must expire\n"
                "+    assert lim.allow('u1', 10.0) is True\n"
            ),
            fail_to_pass=("tests/test_limiter.py::test_exact_boundary_and_denied_not_recorded",),
            pass_to_pass=("tests/test_limiter.py::test_basic_allowance",),
            visible_verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests/test_limiter.py',
            reference_solution_files={
                "ratelimit/limiter.py": (
                    "from __future__ import annotations\n"
                    "from collections import deque\n"
                    "from typing import Deque, Dict\n\n"
                    "class SlidingWindowLimiter:\n"
                    "    def __init__(self, limit: int, window_s: float) -> None:\n"
                    "        self.limit = int(limit)\n"
                    "        self.window_s = float(window_s)\n"
                    "        self._events: Dict[str, Deque[float]] = {}\n\n"
                    "    def allow(self, key: str, now: float) -> bool:\n"
                    "        q = self._events.setdefault(key, deque())\n"
                    "        cutoff = now - self.window_s\n"
                    "        while q and q[0] <= cutoff:\n"
                    "            q.popleft()\n"
                    "        if len(q) >= self.limit:\n"
                    "            return False\n"
                    "        q.append(now)\n"
                    "        return True\n"
                ),
            },
            max_turns=12,
        ),
        EvalTaskSpec(
            task_id="swe_03_dag_lex_toposort",
            suite="swebench",
            category="multi_file_refactor",
            difficulty="medium",
            repo="omni/dagkit",
            init_git_repo=True,
            prompt=(
                "Issue #204 in `dagkit`: `topo_order(deps)` where `deps` maps `node -> list_of_prerequisites` "
                "must (1) return a deterministic lexicographically smallest topological order when multiple nodes are ready "
                "(use a min-heap), (2) include prerequisite-only nodes that do not appear as keys in `deps`, "
                "and (3) raise `CycleError` when a cycle exists. Fix `dagkit/graph.py` without breaking `tests/test_graph.py`."
            ),
            initial_files={
                "dagkit/__init__.py": "from .graph import CycleError, topo_order\n",
                "dagkit/graph.py": (
                    "from __future__ import annotations\n"
                    "from typing import Dict, List, Sequence\n\n"
                    "class CycleError(ValueError):\n"
                    "    pass\n\n"
                    "def topo_order(deps: Dict[str, Sequence[str]]) -> List[str]:\n"
                    "    # BUG: non-deterministic queue, drops prereq-only nodes, ignores cycles\n"
                    "    out: List[str] = []\n"
                    "    indeg = {k: len(v) for k, v in deps.items()}\n"
                    "    ready = [k for k, d in indeg.items() if d == 0]\n"
                    "    while ready:\n"
                    "        cur = ready.pop()\n"
                    "        out.append(cur)\n"
                    "        for k, reqs in deps.items():\n"
                    "            if cur in reqs:\n"
                    "                indeg[k] -= 1\n"
                    "                if indeg[k] == 0:\n"
                    "                    ready.append(k)\n"
                    "    return out\n"
                ),
                "tests/test_graph.py": (
                    "from dagkit.graph import topo_order\n\n"
                    "def test_linear_chain():\n"
                    "    assert topo_order({'a': [], 'b': ['a'], 'c': ['b']}) == ['a', 'b', 'c']\n"
                ),
            },
            test_patch=(
                "diff --git a/tests/test_graph.py b/tests/test_graph.py\n"
                "--- a/tests/test_graph.py\n"
                "+++ b/tests/test_graph.py\n"
                "@@ -1,4 +1,12 @@\n"
                "-from dagkit.graph import topo_order\n"
                "+import pytest\n"
                "+from dagkit.graph import CycleError, topo_order\n"
                " \n"
                " def test_linear_chain():\n"
                "     assert topo_order({'a': [], 'b': ['a'], 'c': ['b']}) == ['a', 'b', 'c']\n"
                "+\n"
                "+def test_lexicographical_implicit_nodes_and_cycle():\n"
                "+    # 'base' is only referenced as a dependency; ready tie-breaks lexicographically\n"
                "+    res = topo_order({'z': ['base'], 'a': ['base'], 'm': ['a', 'z']})\n"
                "+    assert res == ['base', 'a', 'z', 'm']\n"
                "+    with pytest.raises(CycleError):\n"
                "+        topo_order({'a': ['b'], 'b': ['a']})\n"
            ),
            fail_to_pass=("tests/test_graph.py::test_lexicographical_implicit_nodes_and_cycle",),
            pass_to_pass=("tests/test_graph.py::test_linear_chain",),
            visible_verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests/test_graph.py',
            reference_solution_files={
                "dagkit/graph.py": (
                    "from __future__ import annotations\n"
                    "import heapq\n"
                    "from typing import Dict, List, Sequence, Set\n\n"
                    "class CycleError(ValueError):\n"
                    "    pass\n\n"
                    "def topo_order(deps: Dict[str, Sequence[str]]) -> List[str]:\n"
                    "    nodes: Set[str] = set(deps.keys())\n"
                    "    for reqs in deps.values():\n"
                    "        nodes.update(reqs)\n"
                    "    indeg: Dict[str, int] = {n: 0 for n in nodes}\n"
                    "    dependents: Dict[str, List[str]] = {n: [] for n in nodes}\n"
                    "    for node, reqs in deps.items():\n"
                    "        uniq = set(reqs)\n"
                    "        indeg[node] = len(uniq)\n"
                    "        for r in uniq:\n"
                    "            dependents[r].append(node)\n"
                    "    heap = [n for n, d in indeg.items() if d == 0]\n"
                    "    heapq.heapify(heap)\n"
                    "    out: List[str] = []\n"
                    "    while heap:\n"
                    "        cur = heapq.heappop(heap)\n"
                    "        out.append(cur)\n"
                    "        for nxt in dependents[cur]:\n"
                    "            indeg[nxt] -= 1\n"
                    "            if indeg[nxt] == 0:\n"
                    "                heapq.heappush(heap, nxt)\n"
                    "    if len(out) != len(nodes):\n"
                    "        raise CycleError('Dependency cycle detected')\n"
                    "    return out\n"
                ),
            },
            max_turns=12,
        ),
        EvalTaskSpec(
            task_id="swe_04_markdown_escaped_pipe_parser",
            suite="swebench",
            category="bugfix_patch",
            difficulty="hard",
            repo="omni/mdtable",
            init_git_repo=True,
            prompt=(
                "Issue #519 in `mdtable`: `parse_markdown_table(text)` splits cells naively on `|`, "
                "which breaks escaped pipes (`\\|`) inside cell values and fails to unescape `\\|` -> `|`. "
                "Also, rows with fewer cells than headers must be padded with `''` rather than raising IndexError. "
                "Fix `mdtable/parser.py` while keeping `tests/test_parser.py` green."
            ),
            initial_files={
                "mdtable/__init__.py": "from .parser import parse_markdown_table\n",
                "mdtable/parser.py": (
                    "from __future__ import annotations\n"
                    "from typing import Dict, List\n\n"
                    "def _split_row(line: str) -> List[str]:\n"
                    "    s = line.strip()\n"
                    "    if s.startswith('|'):\n"
                    "        s = s[1:]\n"
                    "    if s.endswith('|'):\n"
                    "        s = s[:-1]\n"
                    "    return [c.strip() for c in s.split('|')]\n\n"
                    "def parse_markdown_table(text: str) -> List[Dict[str, str]]:\n"
                    "    lines = [ln for ln in text.strip().splitlines() if ln.strip()]\n"
                    "    if len(lines) < 2:\n"
                    "        return []\n"
                    "    headers = _split_row(lines[0])\n"
                    "    rows: List[Dict[str, str]] = []\n"
                    "    for ln in lines[2:]:\n"
                    "        cells = _split_row(ln)\n"
                    "        rows.append({headers[i]: cells[i] for i in range(len(headers))})\n"
                    "    return rows\n"
                ),
                "tests/test_parser.py": (
                    "from mdtable.parser import parse_markdown_table\n\n"
                    "def test_simple_table():\n"
                    "    md = '| name | role |\\n| --- | --- |\\n| Ada | eng |\\n'\n"
                    "    assert parse_markdown_table(md) == [{'name': 'Ada', 'role': 'eng'}]\n"
                ),
            },
            test_patch=(
                "diff --git a/tests/test_parser.py b/tests/test_parser.py\n"
                "--- a/tests/test_parser.py\n"
                "+++ b/tests/test_parser.py\n"
                "@@ -3,3 +3,10 @@ from mdtable.parser import parse_markdown_table\n"
                " def test_simple_table():\n"
                "     md = '| name | role |\\n| --- | --- |\\n| Ada | eng |\\n'\n"
                "     assert parse_markdown_table(md) == [{'name': 'Ada', 'role': 'eng'}]\n"
                "+\n"
                "+def test_escaped_pipe_and_short_row():\n"
                "+    md = '| expr | note |\\n| --- | --- |\\n| a \\\\| b | ok |\\n| single |\\n'\n"
                "+    assert parse_markdown_table(md) == [\n"
                "+        {'expr': 'a | b', 'note': 'ok'},\n"
                "+        {'expr': 'single', 'note': ''},\n"
                "+    ]\n"
            ),
            fail_to_pass=("tests/test_parser.py::test_escaped_pipe_and_short_row",),
            pass_to_pass=("tests/test_parser.py::test_simple_table",),
            visible_verify_cmd='"{PYTHON}" -m pytest -q -p no:cacheprovider tests/test_parser.py',
            reference_solution_files={
                "mdtable/parser.py": (
                    "from __future__ import annotations\n"
                    "from typing import Dict, List\n\n"
                    "def _split_row(line: str) -> List[str]:\n"
                    "    s = line.strip()\n"
                    "    if s.startswith('|'):\n"
                    "        s = s[1:]\n"
                    "    if s.endswith('|') and not s.endswith('\\\\|'):\n"
                    "        s = s[:-1]\n"
                    "    cells: List[str] = []\n"
                    "    buf: List[str] = []\n"
                    "    i = 0\n"
                    "    while i < len(s):\n"
                    "        if s[i] == '\\\\' and i + 1 < len(s) and s[i + 1] == '|':\n"
                    "            buf.append('|')\n"
                    "            i += 2\n"
                    "            continue\n"
                    "        if s[i] == '|':\n"
                    "            cells.append(''.join(buf).strip())\n"
                    "            buf = []\n"
                    "            i += 1\n"
                    "            continue\n"
                    "        buf.append(s[i])\n"
                    "        i += 1\n"
                    "    cells.append(''.join(buf).strip())\n"
                    "    return cells\n\n"
                    "def parse_markdown_table(text: str) -> List[Dict[str, str]]:\n"
                    "    lines = [ln for ln in text.strip().splitlines() if ln.strip()]\n"
                    "    if len(lines) < 2:\n"
                    "        return []\n"
                    "    headers = _split_row(lines[0])\n"
                    "    rows: List[Dict[str, str]] = []\n"
                    "    for ln in lines[2:]:\n"
                    "        cells = _split_row(ln)\n"
                    "        rows.append({headers[i]: (cells[i] if i < len(cells) else '') for i in range(len(headers))})\n"
                    "    return rows\n"
                ),
            },
            max_turns=12,
        ),
    )


TERMINAL_BENCH_PACK: Tuple[EvalTaskSpec, ...] = _build_terminal_bench_tasks()
SWEBENCH_PACK: Tuple[EvalTaskSpec, ...] = _build_swebench_tasks()
ALL_BUILTIN_TASKS: Tuple[EvalTaskSpec, ...] = TERMINAL_BENCH_PACK + SWEBENCH_PACK
QUICK_TASK_IDS: Tuple[str, ...] = (
    "tb_01_log_forensics",
    "tb_04_json_etl_cli_fix",
    "swe_01_semver_caret_prerelease",
    "swe_02_sliding_window_limiter",
)


def get_builtin_suite(suite: str = "all", *, only_ids: Optional[Sequence[str]] = None) -> List[EvalTaskSpec]:
    """Return built-in portable tasks filtered by suite (`all|quick|terminal_bench|swebench`) and optional IDs."""
    key = (suite or "all").strip().lower().replace("-", "_")
    if key == "terminal_bench":
        tasks = list(TERMINAL_BENCH_PACK)
    elif key == "swebench":
        tasks = list(SWEBENCH_PACK)
    elif key == "quick":
        quick_set = set(QUICK_TASK_IDS)
        tasks = [t for t in ALL_BUILTIN_TASKS if t.task_id in quick_set]
    elif key == "all":
        tasks = list(ALL_BUILTIN_TASKS)
    else:
        raise ValueError(f"Unknown built-in eval suite: {suite!r} (expected all|quick|terminal_bench|swebench)")
    if only_ids:
        wanted = {str(x).strip() for x in only_ids if str(x).strip()}
        tasks = [t for t in tasks if t.task_id in wanted]
    return tasks


def load_external_dataset_tasks(
    dataset_path: Path | str,
    *,
    suite: str = "auto",
    limit: Optional[int] = None,
) -> List[EvalTaskSpec]:
    """Load external SWE-bench or Terminal-Bench JSON/JSONL task manifests into `EvalTaskSpec` records."""
    p = Path(dataset_path).resolve()
    raw_text = p.read_text(encoding="utf-8", errors="replace").strip()
    rows: List[Dict[str, Any]] = []
    if p.suffix.lower() == ".json" or raw_text.startswith("["):
        loaded = json.loads(raw_text) if raw_text else []
        rows = list(loaded) if isinstance(loaded, list) else [loaded]
    else:
        for line in raw_text.splitlines():
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    if limit is not None:
        rows = rows[: max(0, int(limit))]

    out: List[EvalTaskSpec] = []
    for idx, row in enumerate(rows):
        inferred_suite = (suite or "auto").strip().lower().replace("-", "_")
        if inferred_suite == "auto":
            inferred_suite = "swebench" if ("instance_id" in row or "FAIL_TO_PASS" in row or "test_patch" in row) else "terminal_bench"
        tid = str(row.get("instance_id") or row.get("task_id") or row.get("id") or f"ext_{idx + 1:03d}")
        f2p = row.get("FAIL_TO_PASS") or row.get("fail_to_pass") or []
        p2p = row.get("PASS_TO_PASS") or row.get("pass_to_pass") or []
        if isinstance(f2p, str):
            f2p = json.loads(f2p) if f2p.strip().startswith("[") else [f2p]
        if isinstance(p2p, str):
            p2p = json.loads(p2p) if p2p.strip().startswith("[") else [p2p]
        out.append(
            EvalTaskSpec(
                task_id=tid,
                suite=inferred_suite,
                category=str(row.get("category") or inferred_suite),
                difficulty=str(row.get("difficulty") or "medium"),
                prompt=str(row.get("problem_statement") or row.get("instruction") or row.get("prompt") or ""),
                initial_files=dict(row.get("initial_files") or {}),
                visible_tests=dict(row.get("visible_tests") or {}),
                hidden_tests=dict(row.get("hidden_tests") or {}),
                verify_cmd=str(row.get("verify_cmd") or ""),
                visible_verify_cmd=str(row.get("visible_verify_cmd") or ""),
                fail_to_pass=tuple(str(x) for x in f2p),
                pass_to_pass=tuple(str(x) for x in p2p),
                test_patch=str(row.get("test_patch") or ""),
                expected_keywords=tuple(str(x) for x in (row.get("expected_keywords") or [])),
                reference_solution_files=dict(row.get("reference_solution_files") or {}),
                init_git_repo=bool(row.get("init_git_repo", inferred_suite == "swebench")),
                repo=str(row.get("repo") or "external/repo"),
                base_commit=str(row.get("base_commit") or "HEAD"),
                max_turns=int(row.get("max_turns") or 16),
                timeout_s=float(row.get("timeout_s") or 240.0),
                metadata=dict(row.get("metadata") or {}),
            )
        )
    return out


def materialise_task_workspace(task: EvalTaskSpec, workspace: Path) -> Dict[str, Any]:
    """Materialise `task` into a clean isolated directory, optionally initializing git commit history."""
    workspace.mkdir(parents=True, exist_ok=True)

    def _write_files(mapping: Dict[str, str]) -> None:
        for rel, content in mapping.items():
            fp = workspace / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8", newline="\n")

    def _git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(workspace), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )

    base_sha = ""
    extra_base: Dict[str, str] = {}
    if (task.visible_tests or task.hidden_tests or task.fail_to_pass) and "pytest.ini" not in task.initial_files:
        extra_base["pytest.ini"] = "[pytest]\naddopts = -q\n"
    if task.init_git_repo:
        if ".gitignore" not in task.initial_files:
            extra_base[".gitignore"] = "__pycache__/\n*.pyc\n.pytest_cache/\n.ruff_cache/\n.omni/\n.am_swe_state/\n"
        _git(["init", "-q"])
        _git(["config", "user.name", "OmniEval"])
        _git(["config", "user.email", "eval@omni-executor.local"])
        _git(["config", "core.autocrlf", "false"])

        if task.git_history_commits:
            for msg, files in task.git_history_commits:
                _write_files(files)
                _git(["add", "-A"])
                _git(["commit", "-q", "-m", msg])

        if extra_base or task.initial_files or task.visible_tests:
            _write_files(extra_base)
            _write_files(task.initial_files)
            _write_files(task.visible_tests)
            _git(["add", "-A"])
            _git(["commit", "-q", "--allow-empty", "-m", f"base: {task.task_id}"])

        head_p = _git(["rev-parse", "HEAD"])
        base_sha = head_p.stdout.strip() if head_p.returncode == 0 else ""
    else:
        _write_files(extra_base)
        _write_files(task.initial_files)
        _write_files(task.visible_tests)

    return {
        "workspace": str(workspace),
        "git_initialized": task.init_git_repo,
        "base_commit": base_sha,
    }


__all__ = [
    "ALL_BUILTIN_TASKS",
    "EvalTaskSpec",
    "QUICK_TASK_IDS",
    "SWEBENCH_PACK",
    "TERMINAL_BENCH_PACK",
    "get_builtin_suite",
    "load_external_dataset_tasks",
    "materialise_task_workspace",
]
