this repository is QueryGuard — a developer-focused, static application security testing (SAST) tool designed to detect SQL Injection (CWE-89) vulnerabilities in Python source code.

🛡️ What is QueryGuard?
QueryGuard analyzes Python source code using Abstract Syntax Trees (AST) and intra-procedural taint flow tracking. It traces untrusted external inputs (such as HTTP request parameters or command-line input) down to database query execution sinks (like cursor.execute()), flagging unsafe dynamic SQL constructions before code reaches production.

Key Features

AST & Taint Data Flow Analysis: Identifies taint sources (request.args, request.form, input(), etc.) and traces whether they reach SQL execution sinks.
Detection Rule Suite: Features 6 specialized detection rules in 

queryguard/rules/registry.py
:
QG-SQL-001 — SQL String Concatenation: Query built with + operator.

QG-SQL-002 — SQL f-string: Query built using Python f-strings.

QG-SQL-003 — SQL .format(): Query built using .format().

QG-SQL-004 — SQL % Formatting: Query built using % string formatting.

QG-SQL-005 — User Input to SQL (CRITICAL): Confirmed flow of user input into a SQL sink.

QG-SQL-006 — Dynamic SQL (Unknown Origin): Dynamic query where taint cannot be proven safe.

Multiple Output Formats: Terminal console output with code snippets and remediation steps, machine-readable JSON reports, and visual HTML dashboards.
CI/CD Ready: Configurable severity thresholds, ignore rules via .queryguardignore, and exit status codes (0 = clean, 1 = findings detected, 2 = error).

📋 Project Structure & Key Files


pyproject.toml
 — Package configuration, dependencies, and default [tool.queryguard] settings.


queryguard/cli/main.py
 — Typer-based CLI interface.


queryguard/rules/registry.py
 — Rule dispatcher & prioritization engine.


examples/vulnerable_app.py
 — Demonstration script showing vulnerable SQL patterns vs. safe parameterized queries.
