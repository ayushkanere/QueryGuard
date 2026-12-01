# QueryGuard 🛡️

A SQL injection scanner for Python code that runs completely in your browser. It uses a simple taint-tracking engine to check if user input ends up inside a SQL query.

No backend, no build step, no dependencies. It's just one HTML file.


---
##https://youtu.be/4DqFNQnv7a4?si=Z0_JL3fYSDNRM60_

## About

I made QueryGuard to catch unsafe SQL queries in Python code. It looks for queries built with string concatenation, f-strings, `.format()` and `%` formatting, then follows the user input to see if it reaches a database call like `cursor.execute`. When it finds a risky one, it points to the exact line.

It also checks the SQL syntax of the queries it finds, so you get security and syntax feedback in a single scan.

Everything runs locally in your browser. Your code never gets uploaded anywhere.

## Features

- **Taint-flow engine**: tracks user input from where it comes in to the SQL call and shows the whole data-flow path for each finding.
- **Single code editor**: paste Python code and scan it right away. There are 12 built-in samples (concatenation, f-strings, `.format()`, `%` formatting, multiple tainted variables, multiline queries, JOINs) plus some safe parameterized ones.
- **Multi-file scanner**: drag and drop or select multiple `.py` / `.sql` files and scan them all at once. Results show up in a sortable table.
- **Security score**: every scan gives a score from 0 to 100 based on how severe the findings are.
- **SQL syntax checker**: my own lexer and parser that checks SQL grammar separately from the security scan and shows errors with line and column.
- **Multiple dialects**: Generic SQL, MySQL, Oracle, PostgreSQL and SQLite.
- **Export reports**: save findings as JSON, or print/export the full report as HTML or PDF.
- **Dark UI**: simple single-page interface, no UI framework used.

## Detection Rules

| Rule ID | Severity | What it means |
|---|---|---|
| `QG-SQL-001` | CRITICAL | User input reaches a database execute call through unsafe string formatting |
| `QG-SQL-002` | HIGH | A tainted variable is put directly into a SQL statement |
| `QG-SQL-003` | MEDIUM | SQL query built dynamically but the input source is unclear |
| `QG-SQL-004` | HIGH/MEDIUM | Unsafe string formatting used to build SQL |
| `QG-SQL-005` | INFO (safe) | Parameterized query found (`cursor.execute(query, (params,))`) |
| `QG-SQL-006` | INFO (safe) | Constant SQL query with no dynamic input |
| `QG-SQL-007` | INFO (safe) | Plain SQL with no untrusted input flowing in |
| `QG-SYN-001` to `QG-SYN-005` | SYNTAX ERROR | Invalid tokens, unbalanced brackets or quotes, missing keywords or identifiers, or badly formed statements |

## Getting Started

There's nothing to install or build. It's just one static HTML file.

### Run it locally

```bash
git clone https://github.com/ayushkanere/queryguard.git
cd queryguard
```

Then open `index.html` in your browser (double-click it), or start a quick local server:

```bash
python -m http.server 8000
# open http://localhost:8000
```

### Host it on GitHub Pages

1. Rename the HTML file to `index.html` if it isn't already.
2. Push it to your repo's default branch.
3. Go to **Settings → Pages**, set the source to your default branch (root) and save.
4. Your scanner will be live at `https://ayushkanere.github.io/queryguard/` (change the repo name in the link if yours is different).

## How to Use

1. **Single Code Editor** tab: paste or type your Python code, choose a SQL dialect and click **Scan Code / SQL**. You can also use the sample buttons to try vulnerable and safe examples.
2. **Multi-File Project Scanner** tab: drag and drop (or select) multiple `.py` / `.sql` files to scan a whole project together.
3. **Rules & Engine Limitations** tab: lists every rule the engine checks and what it can and can't cover.
4. Click **Export JSON** or **Print / Export Report** to save your results.

## Tech Stack

- Vanilla JavaScript (SQL lexer, parser and taint engine all written from scratch, no analysis libraries)
- HTML5 and CSS3
- [Inter](https://fonts.google.com/specimen/Inter) and [Fira Code](https://fonts.google.com/specimen/Fira+Code) fonts from Google Fonts

## Limitations

- It only does lexical, grammar and data-flow analysis in the browser. It doesn't run your code or connect to a real database.
- Tracking variables across files in the multi-file scanner is best-effort, so it can miss things.
- Static analysis can give false positives and false negatives, so please have a developer or security reviewer check the findings before acting on them.

## Contributing

Issues and pull requests are welcome, especially new test samples, more rules, or improvements to the taint-tracking engine.
