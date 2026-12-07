/**
 * QueryGuard — Multiline SQL Parsing & Statement Boundary Test Suite (Test Cases A-G)
 */

import { Scanner } from '../js/scanner.js';
import { SqlLexer } from '../js/tokenizer.js';
import { SqlParser } from '../js/parser.js';

const scanner = new Scanner();
let passed = 0;
let total = 0;

function assert(condition, message) {
  total++;
  if (condition) {
    console.log(`[PASS] ${message}`);
    passed++;
  } else {
    console.error(`[FAIL] ${message}`);
  }
}

console.log('====================================================');
console.log('  QueryGuard Multiline SQL Parser Test Suite (A-G)  ');
console.log('====================================================\n');

// Test Case A: Valid multiline SELECT (including tabs, CRLF, WHERE with quotes, GROUP BY, HAVING, ORDER BY, LIMIT)
console.log('Test Case A: Valid multiline SELECT:');
{
  const sqlA = "SELECT\r\n\tu.id,\r\n\tu.username,\r\n\tCOUNT(o.id) AS order_count\r\nFROM users u\r\nINNER JOIN orders o ON u.id = o.user_id\r\nWHERE u.status = 'active'\r\n\tAND u.role = 'import'\r\nGROUP BY u.id, u.username\r\nHAVING COUNT(o.id) > 0\r\nORDER BY order_count DESC\r\nLIMIT 25;";
  const res = scanner.scan(sqlA, 'editor.py', 'postgres');
  assert(res.syntaxErrors.length === 0, 'A1: Valid multiline CRLF/tabbed SELECT produces 0 syntax errors');
  assert(res.semanticFindings.length === 0, 'A2: Valid multiline SELECT produces 0 semantic issues');
  assert(res.securityFindings.length === 0, 'A3: Valid multiline SELECT produces 0 security findings');
}

// Test Case B: Valid single-line SELECT
console.log('\nTest Case B: Valid single-line SELECT:');
{
  const sqlB = "SELECT id, name, email FROM users WHERE status = 'active' ORDER BY name LIMIT 10;";
  const res = scanner.scan(sqlB, 'editor.py', 'generic');
  assert(res.syntaxErrors.length === 0, 'B1: Valid single-line SELECT produces 0 syntax errors');
  assert(res.semanticFindings.length === 0, 'B2: Valid single-line SELECT produces 0 semantic issues');
}

// Test Case C: Valid SELECT with blank lines
console.log('\nTest Case C: Valid SELECT with blank lines:');
{
  const sqlC = `
SELECT
    id,

    username

FROM

    users

WHERE

    status = 'active'

ORDER BY

    username ASC;
`;
  const res = scanner.scan(sqlC, 'editor.py', 'generic');
  assert(res.syntaxErrors.length === 0, 'C1: Valid SELECT with blank lines between clauses produces 0 syntax errors');
  assert(res.semanticFindings.length === 0, 'C2: Valid SELECT with blank lines produces 0 semantic issues');
}

// Test Case D: Valid SELECT with comments and quoted keywords
console.log('\nTest Case D: Valid SELECT with comments & keywords inside strings:');
{
  const sqlD = `
-- Lead comment mentioning SELECT FROM WHERE;
/* Multi-line block comment
   containing WHERE status = 'broken';
   and GROUP BY fake_col
*/
SELECT
    id, -- inline comment with FROM
    note
FROM logs
/* mid-query comment */
WHERE note = 'SELECT * FROM fake WHERE 1=1; ORDER BY x'
  AND status != 'def import cursor.'
ORDER BY id DESC;
`;
  const res = scanner.scan(sqlD, 'editor.py', 'generic');
  assert(res.syntaxErrors.length === 0, 'D1: Comments & SQL keywords inside string literals produce 0 syntax errors');
  assert(res.semanticFindings.length === 0, 'D2: Comments & SQL keywords inside string literals produce 0 semantic issues');
}

// Test Case E: Valid SELECT with WHERE and ORDER BY (and Python-hosted multiline string literal)
console.log('\nTest Case E: Valid SELECT with WHERE and ORDER BY:');
{
  const sqlE = `SELECT id, department_id, salary
FROM employees
WHERE department_id = 42
  AND active = TRUE
ORDER BY salary DESC, id ASC`;
  const res = scanner.scan(sqlE, 'editor.py', 'postgres');
  assert(res.syntaxErrors.length === 0, 'E1: Multiline SELECT with WHERE and ORDER BY (no semicolon) produces 0 syntax errors');

  const pyMultiline = `
query = (
    "SELECT id, name "
    "FROM users "
    "WHERE status = 'active' "
    "ORDER BY name"
)
cursor.execute(query)
`;
  const pyRes = scanner.scan(pyMultiline, 'editor.py', 'postgres');
  assert(pyRes.syntaxErrors.length === 0, 'E2: Python parenthesized multiline SQL string produces 0 syntax errors');
  assert(pyRes.securityFindings.length === 0, 'E3: Python static multiline SQL produces 0 security false positives');
}

// Test Case F: Multiple valid SELECT statements separated by semicolons
console.log('\nTest Case F: Multiple valid SELECT statements separated by semicolons:');
{
  const sqlF = `
SELECT id, name
FROM users
WHERE active = 1;

SELECT
    d.department_name,
    COUNT(s.student_id) AS total_students
FROM students s
INNER JOIN departments d ON s.department_id = d.department_id
WHERE d.active = TRUE
GROUP BY d.department_name
HAVING COUNT(s.student_id) > 10
ORDER BY total_students DESC;

(SELECT id FROM archive_users) UNION (SELECT id FROM users);
`;
  const res = scanner.scan(sqlF, 'editor.py', 'postgres');
  assert(res.syntaxErrors.length === 0, 'F1: Multiple semicolon-separated multiline SELECT statements produce 0 syntax errors');
  assert(res.semanticFindings.length === 0, 'F2: Multiple semicolon-separated SELECT statements produce 0 semantic issues');
}

// Test Case G: Actually malformed SELECT statements (must still be detected with accurate line/col!)
console.log('\nTest Case G: Actually malformed SELECT statements:');
{
  const g1 = scanner.scan('SELECT\nFROM users\nWHERE id = 1;', 'editor.py', 'generic');
  assert(g1.syntaxErrors.length > 0, 'G1: Multiline SELECT missing select items (SELECT\\nFROM) still detected as syntax error');
  assert(g1.syntaxErrors[0].line === 2 && g1.syntaxErrors[0].column === 1, `G1b: Exact line 2, col 1 reported (got line ${g1.syntaxErrors[0]?.line}, col ${g1.syntaxErrors[0]?.column})`);

  const g2 = scanner.scan('SELECT id, name\nFROM users\nWHERE;', 'editor.py', 'generic');
  assert(g2.syntaxErrors.length > 0 && g2.syntaxErrors[0].line === 3, 'G2: Empty WHERE clause detected on line 3');

  const g3 = scanner.scan('WHERE id = 1;', 'editor.py', 'generic');
  assert(g3.syntaxErrors.some(e => e.rule === 'QG-SYN-005'), 'G3: Standalone orphan WHERE still flagged as QG-SYN-005');

  const g4 = scanner.scan("SELECT id\nFROM users\nWHERE name = 'unterminated\nORDER BY id;", 'editor.py', 'generic');
  assert(g4.syntaxErrors.some(e => e.rule === 'QG-SYN-002' && e.line === 3), 'G4: Unterminated multiline string literal detected on line 3');

  const g5 = scanner.scan('SELECT id\nFROM users\nORDER BY;', 'editor.py', 'generic');
  assert(g5.syntaxErrors.length > 0 && g5.syntaxErrors[0].line === 3, 'G5: Empty ORDER BY detected on line 3');
}

console.log('\n====================================================');
console.log(`Results: ${passed}/${total} assertions passed.`);
console.log('====================================================');

if (passed !== total) {
  process.exit(1);
}
