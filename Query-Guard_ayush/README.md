# QueryGuard — Browser-Based Static SQL Injection Risk Scanner

QueryGuard is a client-side static security analysis tool designed to detect SQL injection vulnerabilities and evaluate SQL syntax in Python applications and raw SQL scripts directly in the browser.

By leveraging static tokenization, recursive descent parsing, and multi-pass data-flow taint tracking, QueryGuard identifies untrusted inputs flowing into dynamic SQL construction sites without requiring server-side backends or code execution.

---

## Key Features

- **Local Browser Analysis**: All security scanning, parsing, and taint propagation occur entirely inside your browser using standard web APIs. No code is transmitted to external servers.
- **Data-Flow Taint Analysis**: Multi-iteration transitive closure tracks untrusted input sources (e.g., `input()`, `request.args`, `sys.argv`, etc.) across intermediate variable re-assignments and expressions.
- **SQL Injection Detection**: Pinpoints unsafe string concatenation, Python 3 f-strings (`f"..."`), `.format()`, and `%` modulo formatting feeding into database execution sinks (`cursor.execute()`).
- **Safe Query Identification**: Recognizes driver-level parameterized queries (`cursor.execute(sql, (params,))`) and constant queries, reducing false positives.
- **Visual Data-Flow Timeline**: Renders step-by-step visual propagation traces from source to sink.
- **Embedded SQL Syntax Parser**: Validates SQL statements against grammatical rules across multiple SQL dialects (Generic, MySQL, Oracle, PostgreSQL, SQLite).
- **Multi-File Batch Scanner**: Drag-and-drop batch scanning for auditing multiple `.py` and `.sql` project files with summary metrics and per-file inspection.
- **Report Export**: Downloadable structured JSON security reports and printable PDF reports.

---

## Technology Stack

- **Markup**: HTML5 (Clean, semantic document structure)
- **Styling**: CSS3 (Custom design system with CSS custom properties, responsive layout, dark cybersecurity theme)
- **Scripting**: Vanilla JavaScript (ES2022+ ES Modules)
- **Dependencies**: None (Zero runtime npm dependencies, zero frameworks, zero backend requirements)

---

## Modular Architecture & Folder Structure

```
QueryGuard/
│
├── index.html              # Clean semantic HTML entry point
├── README.md               # Project documentation & usage guide
│
├── css/
│   ├── style.css           # Global reset, typography, theme variables & layout
│   ├── components.css      # Component styling (cards, badges, editor, dropzone)
│   └── responsive.css      # Tablet and mobile viewport breakpoints
│
└── js/
    ├── app.js              # Application entry point & event coordinator
    ├── ui.js               # UI tab switching, status indicators & button states
    ├── editor.js           # Code editor controller & line count tracker
    ├── samples.js          # Built-in test suite & sample catalog
    ├── scanner.js          # Single-code scan orchestrator
    ├── tokenizer.js        # SqlLexer lexical analyzer for SQL tokens
    ├── parser.js           # SqlParser recursive descent syntax validator
    ├── taint-engine.js     # Data-flow taint tracking & transitive propagation
    ├── rules.js            # Security rules, score formulas & fix generators
    ├── analyzer.js         # QueryGuardEngine core static analysis pipeline
    ├── findings.js         # Security findings & syntax error HTML renderer
    ├── dataflow.js         # Data-flow step-by-step trace visualizer
    ├── batch-scanner.js    # Multi-file batch project reader & auditor
    └── report.js           # JSON and print/PDF report exporter
```

---

## How the Static Scanner Works

The QueryGuard engine runs a multi-layered static analysis pipeline:

```
[Source Code] 
      │
      ▼
Layer 1 & 2: Statement Preprocessor
(Extracts statements, resolves multiline strings & parenthesized continuations)
      │
      ▼
Layer 3 & 5: Source Detection & Variable Assignments
(Identifies user input sources e.g. input(), request.args, sys.argv)
      │
      ▼
Layer 6: Transitive Taint Propagation Engine
(Propagates taint across variable reassignments up to 10 iterations)
      │
      ▼
Layer 4, 7 & 8: SQL Detection, Dynamic Construction & Sink Analysis
(Extracts SQL statements, detects f-strings/concat/format, checks cursor.execute sinks)
      │
      ▼
Embedded SQL Parser (SqlLexer & SqlParser)
(Tokenizes and parses extracted SQL statements for grammatical syntax errors)
      │
      ▼
Layer 9, 10 & 11: Security Rule Evaluation & Scoring
(Applies QG-SQL-* rules, calculates score deductions, and formats data-flow traces)
```

### Security Rules Catalog

- **QG-SQL-001 (CRITICAL)**: User-controlled input flows directly into dynamic SQL construction and database execution sink.
- **QG-SQL-002 (HIGH)**: Tainted or user-influenced variable interpolated into SQL statement.
- **QG-SQL-003 (MEDIUM)**: Dynamic SQL query constructed with unconfirmed input origin in scope.
- **QG-SQL-004 (HIGH/MEDIUM)**: Unsafe string formatting used for SQL creation.
- **QG-SQL-005 (INFO - SAFE)**: Safe parameterized query detected (`cursor.execute(query, (params,))`).
- **QG-SQL-006 (INFO - SAFE)**: Constant SQL query detected without dynamic interpolation.
- **QG-SQL-007 (INFO - SAFE)**: Plain SQL query structure detected without user-input flow.
- **QG-SYN-001 through 005 (SYNTAX ERROR)**: SQL grammar, punctuation, keyword, or identifier errors.

---

## How to Run Locally

Because QueryGuard is built using standard **JavaScript ES Modules (`import`/`export`)**, modern browsers restrict module loading via `file://` URLs due to CORS security policies. The application must be served over a local HTTP server.

### Option 1: VS Code Live Server (Recommended)
1. Open the `QueryGuardhtml` folder in Visual Studio Code.
2. Install the **Live Server** extension (by Ritwick Dey) if not already installed.
3. Right-click on `index.html` and select **Open with Live Server**.
4. The application will open at `http://127.0.0.1:5500/index.html`.

### Option 2: Python HTTP Server
If Python is installed on your system, open a terminal in this directory and run:
```bash
python -m http.server 8000
```
Then navigate to `http://localhost:8000/index.html` in your web browser.

### Option 3: Node `npx serve` or `http-server`
```bash
npx serve .
# or
npx http-server -p 8000
```

---

## Limitations

- **Static Analysis Scope**: QueryGuard is a client-side static analyzer that does not execute Python code or connect to live database engines.
- **Dynamic Language Constraints**: Python runtime features such as `getattr()`, `eval()`, complex metaclasses, reflection, or indirect dynamic function calls cannot be fully traced.
- **Inter-procedural / Multi-module Flow**: Data-flow tracking evaluates assignments and scopes within the provided source. Complex inter-file symbol resolution across external packages is supported on a best-effort basis.
- **Heuristic Boundaries**: While QueryGuard detects common SQL injection patterns with high precision, it does not guarantee that code is 100% bug-free or secure. Security findings should always be verified by a qualified developer or security auditor.

---

## Future Scope

- Enhanced AST parsing support for full Python grammar constructs via WebAssembly.
- Support for ORM-specific injection risks (e.g., SQLAlchemy `text()`, Django `extra()` or `.raw()`).
- Automated diff-based patch generation and inline code editor replacement.
- Integration with CI/CD pipelines via headless browser runners (Puppeteer / Playwright).
