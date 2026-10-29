<img width="1920" height="1020" alt="image" src="https://github.com/user-attachments/assets/429748c6-5683-4d45-949c-9cc804869adc" />
<img width="1152" height="765" alt="Screenshot 2026-09-03 232924" src="https://github.com/user-attachments/assets/fed19c44-5082-4c7b-a9db-4eb1e249ffae" />
<img width="1151" height="726" alt="Screenshot 2026-09-03 233024" src="https://github.com/user-attachments/assets/60c24951-a0ea-4dee-bc67-99cf1dacbdf8" />
 # QueryGuard 🛡️

**Advanced SQL Injection Risk Scanner** — a self-contained, browser-based static analyzer for detecting SQL injection vulnerabilities in Python source code, powered by a lightweight taint-tracking engine.

No backend, no build step, no dependencies — everything runs client-side in a single HTML file.

---

## Overview

QueryGuard scans Python code for unsafe, dynamically-built SQL queries (string concatenation, f-strings, `.format()`, `%` formatting, etc.), traces how untrusted input flows into a query, and flags the exact line where a database call becomes a risk. It also runs a lightweight SQL grammar check on the queries it finds, so you get security *and* syntax feedback in one pass.

Everything happens locally in the browser — no code is ever uploaded or sent to a server.

## Features

- 🔍 **Taint-Flow Security Engine** — traces user-controlled input from source to SQL sink (`cursor.execute`, etc.) and visualizes the full data-flow path for each finding.
- 📝 **Single Code Editor Mode** — paste Python code and scan it instantly, with a built-in library of 12 test samples covering common injection patterns (concatenation, f-strings, `.format()`, `%`-formatting, multi-variable taint, multiline queries, JOINs) as well as safe/parameterized examples.
- 📂 **Multi-File Project Scanner** — drag and drop or select multiple `.py` / `.sql` files for a batch security and syntax audit, summarized in a sortable results table.
- 🧮 **Security Scoring** — every scan produces a 0–100 security score based on the severity of findings.
- 🧾 **SQL Syntax Checker** — a custom lexer/parser validates SQL grammar independently of the security scan and reports syntax errors with line/column pointers.
- 🌐 **Multi-Dialect Support** — Generic SQL, MySQL, Oracle, PostgreSQL, and SQLite.
- 💾 **Exportable Reports** — export findings as a JSON report, or print/export the full report as HTML/PDF.
- 🎨 **Dark, Responsive UI** — clean single-page interface with no external UI framework dependencies.

## Detection Rules

| Rule ID | Severity | Description |
|---|---|---|
| `QG-SQL-001` | CRITICAL | User-controlled input reaches a database execution sink via unsafe dynamic string formatting |
| `QG-SQL-002` | HIGH | Tainted or user-influenced variable interpolated into a SQL statement |
| `QG-SQL-003` | MEDIUM | Dynamic SQL query constructed with unconfirmed input origin |
| `QG-SQL-004` | HIGH/MEDIUM | Unsafe string formatting used for SQL creation |
| `QG-SQL-005` | INFO (safe) | Parameterized query detected (`cursor.execute(query, (params,))`) |
| `QG-SQL-006` | INFO (safe) | Constant SQL query detected without dynamic input |
| `QG-SQL-007` | INFO (safe) | Plain SQL structure detected without untrusted input flow |
| `QG-SYN-001`–`005` | SYNTAX ERROR | Invalid tokens, unbalanced punctuation, missing keywords/identifiers, or malformed statement structure |

## Getting Started

QueryGuard is a single static HTML file — there's nothing to install or build.

### Run it locally

```bash
git clone https://github.com/ayushkanere/queryguard.git
cd queryguard
```

Then just open `index.html` in your browser (double-click it, or run a quick local server):

```bash
python -m http.server 8000
# visit http://localhost:8000
```

### Host it on GitHub Pages

1. Rename the HTML file to `index.html` (if it isn't already).
2. Push it to your repository's default branch.
3. In your repo, go to **Settings → Pages**, set the source to your default branch (root), and save.
4. Your live scanner will be available at `https://ayushkanere.github.io/queryguard/` (adjust the repo name if you name it differently).

## Usage

1. **Single Code Editor** tab — paste or type Python code, pick a SQL dialect, and click **Scan Code / SQL**. Use the built-in sample buttons to try known vulnerable and safe patterns.
2. **Multi-File Project Scanner** tab — drag and drop (or select) multiple `.py`/`.sql` files to audit a whole project at once.
3. **Rules & Engine Limitations** tab — reference for every rule the engine checks, and what the analyzer does and doesn't cover.
4. Use **Export JSON** or **Print / Export Report** to save your scan results.

## Tech Stack

- Vanilla JavaScript (custom SQL lexer, parser, and taint-analysis engine — no external analysis libraries)
- HTML5 + CSS3
- [Inter](https://fonts.google.com/specimen/Inter) & [Fira Code](https://fonts.google.com/specimen/Fira+Code) via Google Fonts

## Limitations

- Performs client-side lexical, grammar, and data-flow analysis only — it does not execute code or connect to a real database engine.
- Inter-file variable tracking in the batch scanner is best-effort, not exhaustive.
- Static analysis can produce false positives/negatives; findings should be reviewed by a developer or security auditor before acting on them.

## Contributing

Issues and pull requests are welcome — especially new test samples, additional rule coverage, or improvements to the taint-tracking engine.
