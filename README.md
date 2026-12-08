# QueryGuard — Advanced SQL Injection Risk Scanner

## Live website -  ****https://queryguard-1.onrender.com****

[![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml)
[![JavaScript](https://img.shields.io/badge/JavaScript-ES%20Modules-yellow.svg)](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/app.js)
[![Dependencies](https://img.shields.io/badge/dependencies-0%20(None)-brightgreen.svg)](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/index.html)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/README.md)
[![Tests](https://img.shields.io/badge/tests-57%2F57%20passing-success.svg)](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/tests/regression.mjs)

**QueryGuard** is a fast, lightweight, self-contained, browser-based static security analyzer for detecting SQL injection vulnerabilities in Python code and auditing SQL syntax. 

Featuring client-side lexical analysis, a recursive descent SQL grammar parser, and transitive multi-pass data-flow taint tracking, QueryGuard evaluates code locally in your browser—requiring **zero backend servers**, **zero npm build steps**, and **zero external dependencies**.

---

## Table of Contents

- [Overview & Architecture](#overview--architecture)
- [Key Features](#key-features)
- [Project Directory Structure](#project-directory-structure)
- [Module Responsibilities](#module-responsibilities)
- [Static Analysis Pipeline](#static-analysis-pipeline)
- [Security & Syntax Rules Catalog](#security--syntax-rules-catalog)
- [Built-In Test Suite](#built-in-test-suite)
- [Running Locally](#running-locally)
- [Running Automated Tests](#running-automated-tests)
- [Limitations](#limitations)
- [Future Scope](#future-scope)
- [Security Disclaimer](#security-disclaimer)

---

## Overview & Architecture

QueryGuard operates entirely within client-side browser runtimes using native web standards (HTML5, CSS3, and ES Modules). It implements a multi-layered static analysis engine that extracts statements, traces untrusted inputs from sources to database sinks, computes security deductions, and presents interactive visual data-flow timelines.

```mermaid
flowchart TD
    A["Python / SQL Source Input"] --> B["Statement Preprocessor\n(Multiline strings, continuations)"]
    B --> C["Taint Engine\n(detectSourcesAndInitialTaint)"]
    C --> D["Transitive Taint Propagation\n(Iterative variable tracking)"]
    D --> E["SQL Detection & Construction\n(f-strings, concat, .format, %)"]
    E --> F["Sink Analysis\n(cursor.execute, executemany, raw)"]
    E --> G["SQL Lexer & Recursive Parser\n(SqlLexer & SqlParser)"]
    G --> H["Grammar & Syntax Diagnostics\n(QG-SYN-* rules)"]
    F --> I["Security Rule Engine\n(QG-SQL-* rules)"]
    H --> J["Findings & Scoring Renderer\n(100 - severity deductions)"]
    I --> J
    J --> K["UI Dashboard / JSON Export"]
```

---

## Key Features

- **100% Client-Side Privacy**: Code analysis happens entirely inside your browser memory. No code, tokens, or queries are ever sent to external cloud APIs or remote servers.
- **Transitive Data-Flow Taint Tracking**: Computes multi-hop variable propagation across complex reassignments (`user_id = input() -> student_id = user_id -> value = student_id -> query = ... + value`).
- **Comprehensive String Formats Caught**:
  - Direct string concatenation (`"..." + user_input + "..."`)
  - Python 3 formatted string literals (`f"SELECT * FROM users WHERE id = {user_id}"`)
  - Str.format calls (`"SELECT ... WHERE id = '{}'".format(user_id)`)
  - Modulo formatting (`"SELECT ... WHERE id = '%s'" % user_id`)
- **Safe Query Recognition**: Identifies parameterized database queries using driver placeholders (`cursor.execute(query, (params,))`) and constant queries, reducing false positive noise.
- **Visual Data-Flow Timeline**: Renders clear step-by-step visual propagation traces:
  `Source (Input)` → `Propagation (Assignment)` → `Construction (Dynamic SQL)` → `Sink (Database Execution)`.
- **Multi-Dialect SQL Syntax Parser**: Grammar checking for **Generic SQL**, **MySQL**, **Oracle**, **PostgreSQL**, and **SQLite**.
- **Multi-File Batch Project Scanner**: Drag-and-drop batch upload for auditing multiple `.py` and `.sql` project files simultaneously with an overview summary table and drill-down file inspections.
- **Reporting**: Export findings to machine-readable JSON or print clean PDF summary reports.

---

## Project Directory Structure

```
QueryGuard/
│
├── index.html                       # Application interface & layout
├── README.md                        # Documentation & technical guide
│
├── css/
│   ├── style.css                    # Design system variables, reset & base layout
│   ├── components.css               # Cards, badges, editor, dropzone & tables
│   └── responsive.css               # Media queries for tablet & mobile devices
│
├── js/
│   ├── app.js                       # Main application entry point & event coordinator
│   ├── ui.js                        # Navigation tabs, status indicators & button states
│   ├── editor.js                    # Code editor controller & live line count tracker
│   ├── samples.js                   # 12 built-in test suite code samples
│   ├── scanner.js                   # Single-code scan orchestrator
│   ├── tokenizer.js                 # SqlLexer lexical analyzer for SQL tokens
│   ├── parser.js                    # SqlParser recursive descent syntax validator
│   ├── taint-engine.js              # Source detection & transitive taint propagation
│   ├── rules.js                     # Security rules catalog, score formulas & fix generators
│   ├── analyzer.js                  # QueryGuardEngine core static analysis pipeline
│   ├── findings.js                  # Finding cards, syntax error cards & metrics renderer
│   ├── dataflow.js                  # Data-flow timeline step-by-step visualizer
│   ├── batch-scanner.js             # Multi-file batch project reader & auditor
│   └── report.js                    # JSON export and print/PDF report generator
│
└── tests/
    └── regression.mjs               # Automated regression & unit test suite (57 tests)
```

---

## Module Responsibilities

| Module | File | Responsibilities |
|---|---|---|
| **Entry Point** | [app.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/app.js) | Bootstraps UI, binds event listeners, manages state, coordinates scans. |
| **UI Controller** | [ui.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/ui.js) | Tab switching, scan status indicator, sample button active states. |
| **Editor** | [editor.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/editor.js) | Manages textarea input, live line statistics, clearing and loading code. |
| **Test Samples** | [samples.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/samples.js) | Stores all 12 built-in test cases for immediate loading and verification. |
| **Orchestrator** | [scanner.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/scanner.js) | Single-code scan coordinator; handles dialect options and errors. |
| **Tokenizer** | [tokenizer.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/tokenizer.js) | Lexer converting SQL source into token streams with line & column offsets. |
| **Parser** | [parser.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/parser.js) | Recursive descent parser validating clauses, expressions, and grammar. |
| **Taint Engine** | [taint-engine.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/taint-engine.js) | Identifies sources and computes transitive taint closure across variables. |
| **Rule Engine** | [rules.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/rules.js) | Security & syntax rule definitions, weights, and score calculations. |
| **Core Analyzer** | [analyzer.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/analyzer.js) | Multi-layered pipeline coordinating taint tracking, SQL checking, and sinks. |
| **Findings** | [findings.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/findings.js) | Generates HTML cards for findings, syntax errors, and metrics. |
| **Data-Flow** | [dataflow.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/dataflow.js) | Generates step-by-step visual trace DOM with XSS sanitization. |
| **Batch Scanner** | [batch-scanner.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/batch-scanner.js) | Multi-file drag-and-drop file ingestion, file summary table, and inspection. |
| **Reports** | [report.js](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/js/report.js) | Exports structured JSON report files or launches the browser print view. |

---

## Static Analysis Pipeline

The static analysis pipeline proceeds through 11 distinct evaluation stages:

1. **Statement Extraction**: Scans physical lines into logical statements, joining multiline strings (`"""` or `'''`) and parenthesized continuations (`query = ("..." \n "...")`).
2. **Untrusted Source Identification**: Inspects assignments against known taint sources:
   - `input()`, `raw_input()`
   - `sys.argv`
   - `os.environ`, `os.getenv`
   - `request.args`, `request.form`, `request.json`, `request.values`, `request.GET`, `request.POST`, `flask.request`
3. **Transitive Taint Closure**: Propagates taint across variable re-assignments through an iterative fixed-point loop (up to 10 iterations).
4. **SQL Construction Inspection**: Detects variables storing SQL queries and checks if they use string concatenation (`+`), f-strings (`f"..."`), `.format()`, or `%` formatting.
5. **Database Sink Analysis**: Identifies database execution sinks (`cursor.execute()`, `executemany()`, `read_sql()`, `raw()`) and maps parameters.
6. **Embedded SQL Grammar Parsing**: Passes extracted SQL strings into `SqlLexer` and `SqlParser` to check for invalid syntax, missing clauses, or malformed queries.
7. **Rule Application & Severity Scoring**: Matches security patterns against the rule set and calculates the final security score ($100 - \sum \text{Deductions}$).

---

## Security & Syntax Rules Catalog

### Security Rules

| Rule ID | Severity | Deduction | Description |
|---|---|---|---|
| **QG-SQL-001** | `CRITICAL` | -35 pts | Untrusted user input reaches a database sink via unsafe dynamic SQL construction. |
| **QG-SQL-002** | `HIGH` | -20 pts | Tainted or user-influenced variable interpolated into SQL statement. |
| **QG-SQL-003** | `MEDIUM` | -10 pts | Dynamic SQL query constructed with unconfirmed input origin in scope. |
| **QG-SQL-004** | `HIGH` | -20 pts | Unsafe string formatting used for SQL creation. |
| **QG-SQL-005** | `INFO` (Safe) | 0 pts | Parameterized query detected (`cursor.execute(query, (param,))`). Safe binding. |
| **QG-SQL-006** | `INFO` (Safe) | 0 pts | Constant SQL query detected without dynamic interpolation. |
| **QG-SQL-007** | `INFO` (Safe) | 0 pts | Plain SQL query structure detected without untrusted input flow. |

### Syntax Rules

| Rule ID | Severity | Category | Description |
|---|---|---|---|
| **QG-SYN-001** | `ERROR` | Token Error | Unexpected token, invalid operator, or illegal character in SQL statement. |
| **QG-SYN-002** | `ERROR` | Punctuation | Unbalanced parentheses, unclosed quotes, or missing punctuation. |
| **QG-SYN-003** | `ERROR` | Keyword | Incomplete or missing keyword in SQL clause structure (e.g. missing `BY` in `GROUP BY`). |
| **QG-SYN-004** | `ERROR` | Identifier | Missing table name, column identifier, or alias in SQL clause. |
| **QG-SYN-005** | `ERROR` | Structure | Invalid statement family structure or unexpected statement beginning. |

---

## Built-In Test Suite

QueryGuard includes 12 built-in test samples covering standard vulnerability patterns and safe queries:

| Sample Name | Category | Primary Pattern Tested | Expected Result |
|---|---|---|---|
| **Basic Concatenation** (`concat`) | Vulnerable | `"..." + username + "'"` into `cursor.execute` | `CRITICAL` (QG-SQL-001), Score 65 |
| **Long SQL (JOIN + HAVING)** (`long`) | Vulnerable | Triple-quoted multiline SQL with concatenation | `CRITICAL` (QG-SQL-001), Score 65 |
| **f-string Injection** (`fstring`) | Vulnerable | Python 3 `f"SELECT ... {user_id}"` | `CRITICAL` (QG-SQL-001), Score 65 |
| **.format() Injection** (`format`) | Vulnerable | `"SELECT ... '{}'".format(user_name)` | `CRITICAL` (QG-SQL-001), Score 65 |
| **% Formatting Injection** (`percent`) | Vulnerable | `"SELECT ... '%s'" % auth_token` | `CRITICAL` (QG-SQL-001), Score 65 |
| **Multi-Variable Taint** (`multivar`) | Vulnerable | 3-hop transitive propagation (`a -> b -> c -> query`) | `CRITICAL` (QG-SQL-001), Score 65 |
| **Multiline SQL Injection** (`multiline`) | Vulnerable | Parenthesized multiline string concatenation | `CRITICAL` (QG-SQL-001), Score 65 |
| **JOIN + SQL Injection** (`join`) | Vulnerable | String concatenation inside JOIN query | `CRITICAL` (QG-SQL-001), Score 65 |
| **Safe Parameterized** (`safe_param`) | Safe | `cursor.execute(query, (user_id,))` | `SAFE` (QG-SQL-005), Score 100 |
| **Safe Constant Query** (`safe_const`) | Safe | Constant string query without parameters | `SAFE` (QG-SQL-006), Score 100 |
| **Complex Safe JOIN** (`safe_join`) | Safe | Multiline aggregate JOIN with HAVING & ORDER BY | `SAFE` (QG-SQL-006), Score 100 |
| **College SQL Query** (`college_sql`) | Safe | Raw SQL file with subqueries and joins | `SAFE` (QG-SQL-007), Score 100 |

---

## Running Locally

Because QueryGuard uses standard **JavaScript ES Modules (`import`/`export`)**, modern web browsers restrict module loading over direct `file://` URLs due to CORS security policies. The project must be served over a local HTTP server.

### Option 1: VS Code Live Server (Easiest)
1. Open the project folder in **Visual Studio Code**.
2. Install the **Live Server** extension (by Ritwick Dey).
3. Right-click on [index.html](file:///c:/Users/HP/sql%20queries%20issues/QueryGuard/QueryGuardhtml/index.html) and select **Open with Live Server**.
4. The application will open at `http://127.0.0.1:5500/index.html`.

### Option 2: Python HTTP Server
If Python is installed on your computer, open a terminal in the project directory and run:
```bash
python -m http.server 8000
```
Then visit:
```
http://localhost:8000/index.html
```

### Option 3: Node `npx serve` or `http-server`
```bash
npx serve .
# or
npx http-server -p 8000
```

---

## Running Automated Tests

QueryGuard includes an automated unit and regression test suite verifying all 14 ES modules, all 12 test samples, syntax parsing, and HTML rendering:

```bash
node tests/regression.mjs
```

### Test Output:
```
====================================================
       QueryGuard Automated Regression Tests        
====================================================

1. Testing Built-in Test Suite Samples:
[PASS] Sample 'concat' correctly flags vulnerability
[PASS] Sample 'concat' severity classified as CRITICAL
[PASS] Sample 'concat' mapped to rule QG-SQL-001
[PASS] Sample 'concat' score deducted appropriately (<= 65)
[PASS] Sample 'concat' data-flow timeline generated (>= 2 steps)
...
[PASS] Sample 'safe_param' marked safe (0 vulnerabilities)
[PASS] Sample 'safe_param' receives 100/100 score
[PASS] Sample 'safe_param' generates informational safe query card
...
2. Testing SQL Syntax Grammar & Parsing:
[PASS] Malformed SQL produces syntax errors
[PASS] Error rule mapped to QG-SYN category

3. Testing Findings & DataFlow HTML Rendering:
[PASS] escapeHtml prevents XSS
[PASS] renderDataFlowTrace generates valid timeline DOM
[PASS] renderFindingCard generates complete card HTML

====================================================
Results: 57/57 assertions passed successfully.
====================================================
```

---

## Limitations

- **Static Scope**: QueryGuard is a client-side static source analyzer. It does not execute Python code, compile bytecode, or connect to a live database engine.
- **Dynamic Language Constraints**: Highly dynamic Python constructs (such as `eval()`, `exec()`, `getattr()` on dynamic objects, metaclasses, or indirect runtime reflection) cannot be resolved through static heuristics alone.
- **Inter-procedural Tracking**: Variable tracking operates on a per-file scope. Complex cross-file symbol resolution across external packages is handled on a best-effort basis.
- **Heuristic Boundaries**: While QueryGuard identifies common SQL injection patterns with high precision, no static analyzer can guarantee that an application is 100% bug-free.

---

## Future Scope

- WebAssembly-based Python AST parser for full Python 3 grammar evaluation.
- ORM vulnerability pattern rules (SQLAlchemy `text()`, Django `extra()` / `.raw()`).
- Automated diff generator suggesting direct code replacements in the editor.
- Headless CI/CD GitHub Action runner for automated repository pull request scanning.

---

## Security Disclaimer

QueryGuard is designed for educational, developer audit, and static code quality review purposes. It provides automated detection of common SQL injection anti-patterns and SQL syntax errors, but does not replace comprehensive penetration testing, dynamic application security testing (DAST), or formal security code reviews by human security professionals.
