/**
 * QueryGuard — Comprehensive SQL Parser, Semantic, Dialect & Security Test Suite
 */

import { Scanner } from '../js/scanner.js';
import { renderSingleResults } from '../js/findings.js';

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
console.log('  QueryGuard Advanced SQL & Security Test Suite     ');
console.log('====================================================\n');

// 1. Valid SQL Queries (with Schema DDL -> complete validation)
console.log('1. Valid SQL Queries (Schema-Backed Complete Validation):');
{
  const sql = `
    CREATE TABLE departments (
      department_id INT PRIMARY KEY,
      department_name VARCHAR(100) NOT NULL
    );
    CREATE TABLE students (
      student_id INT PRIMARY KEY,
      department_id INT,
      marks NUMERIC(5, 2)
    );
    SELECT d.department_name, COUNT(s.student_id) AS total_students, AVG(s.marks) AS avg_marks
    FROM students s
    INNER JOIN departments d ON s.department_id = d.department_id
    GROUP BY d.department_name
    HAVING COUNT(s.student_id) > 5
    ORDER BY total_students DESC;
  `;
  const res = scanner.scan(sql, 'valid.sql', 'postgres');
  assert(res.syntaxErrors.length === 0, 'Valid DDL + JOIN + GROUP BY has 0 syntax errors');
  assert(res.semanticFindings.length === 0, 'Valid DDL + JOIN + GROUP BY has 0 semantic issues');
  assert(res.securityFindings.length === 0, 'Valid SQL has 0 security issues');
  assert(res.validationComplete === true, 'Schema-backed valid query marks validationComplete=true');
  assert(res.score === 100, 'Schema-backed valid query achieves 100/100 score');
}

// 2. Invalid SQL Syntax
console.log('\n2. Invalid SQL Syntax:');
{
  const r1 = scanner.scan('SELECT FROM users;', 's1.sql', 'generic');
  assert(r1.syntaxErrors.length > 0 && r1.score < 100, 'SELECT FROM users detected as syntax error and score < 100');

  const r2 = scanner.scan("SELECT * FROM users WHERE name = 'unclosed", 's2.sql', 'generic');
  assert(r2.syntaxErrors.some(e => e.rule === 'QG-SYN-002' && e.line === 1 && e.column > 0), 'Unterminated string literal detected with line/col');

  const r3 = scanner.scan('SELECT id FROM users /* unclosed comment', 's3.sql', 'generic');
  assert(r3.syntaxErrors.some(e => e.rule === 'QG-SYN-002'), 'Unterminated block comment detected');

  const r4 = scanner.scan('SELECT id FROM users WHERE id = 1 EXTRA_GARBAGE;', 's4.sql', 'generic');
  assert(r4.syntaxErrors.some(e => e.rule === 'QG-SYN-001'), 'Trailing unexpected tokens detected');
}

// 3. Invalid Table Names (Schema-Backed)
console.log('\n3. Invalid Table Names:');
{
  const sql = `
    CREATE TABLE users (id INT, username VARCHAR(50));
    SELECT id FROM userz;
  `;
  const res = scanner.scan(sql, 'tbl.sql', 'generic');
  assert(res.semanticFindings.some(f => f.rule === 'QG-SEM-001' && f.severity === 'HIGH'), 'Unknown table userz flagged with QG-SEM-001');
  assert(res.score < 100, 'Invalid table lowers overall score below 100');
}

// 4. Invalid & Ambiguous Column Names
console.log('\n4. Invalid & Ambiguous Column Names:');
{
  const sql = `
    CREATE TABLE users (id INT, name VARCHAR(50));
    CREATE TABLE orders (id INT, user_id INT, total NUMERIC);
    SELECT u.email, id FROM users u INNER JOIN orders o ON u.id = o.user_id;
  `;
  const res = scanner.scan(sql, 'col.sql', 'generic');
  assert(res.semanticFindings.some(f => f.rule === 'QG-SEM-002' && f.desc.includes("'email'")), 'Invalid column u.email flagged');
  assert(res.semanticFindings.some(f => f.rule === 'QG-SEM-002' && f.severity === 'MEDIUM' && f.desc.includes('Ambiguous') || f.title.includes('Ambiguous')), 'Ambiguous unqualified column id flagged');
}

// 5. Incorrect GROUP BY & Aggregate Usage
console.log('\n5. Incorrect GROUP BY & Aggregates:');
{
  const r1 = scanner.scan('SELECT department, name, COUNT(*) FROM employees GROUP BY department;', 'gb1.sql', 'postgres');
  assert(r1.semanticFindings.some(f => f.rule === 'QG-SEM-003' && f.severity === 'HIGH'), 'Unaggregated column name flagged as QG-SEM-003');

  const r2 = scanner.scan('SELECT id FROM employees WHERE COUNT(id) > 5;', 'gb2.sql', 'generic');
  assert(r2.semanticFindings.some(f => f.rule === 'QG-SEM-003' && f.title.includes('WHERE')), 'Aggregate in WHERE clause flagged');

  const r3 = scanner.scan('SELECT SUM(COUNT(id)) FROM employees;', 'gb3.sql', 'generic');
  assert(r3.semanticFindings.some(f => f.rule === 'QG-SEM-003' && f.title.includes('Nested')), 'Nested aggregate flagged');

  const r4 = scanner.scan('SELECT id FROM employees HAVING id > 5;', 'gb4.sql', 'generic');
  assert(r4.semanticFindings.some(f => f.rule === 'QG-SEM-003' && f.title.includes('HAVING')), 'HAVING without GROUP BY/aggregate flagged');
}

// 6. Incorrect JOIN Relationships & Aliases
console.log('\n6. Incorrect JOIN Relationships & Aliases:');
{
  const r1 = scanner.scan('SELECT u.id FROM users u INNER JOIN orders o;', 'j1.sql', 'generic');
  assert(r1.semanticFindings.some(f => f.rule === 'QG-SEM-004' && f.title.includes('Missing JOIN')), 'INNER JOIN missing ON/USING flagged');

  const r2 = scanner.scan('SELECT u.id FROM users u INNER JOIN orders u ON u.id = u.user_id;', 'j2.sql', 'generic');
  assert(r2.semanticFindings.some(f => f.rule === 'QG-SEM-004' && f.title.includes('Duplicate')), 'Duplicate alias u flagged');

  const r3 = scanner.scan('SELECT x.id FROM users u INNER JOIN orders o ON u.id = o.user_id;', 'j3.sql', 'generic');
  assert(r3.semanticFindings.some(f => f.rule === 'QG-SEM-002' && f.desc.includes("'x'")), 'Unknown alias x flagged');

  const r4 = scanner.scan('SELECT u.id FROM users u INNER JOIN orders o ON u.id = u.id;', 'j4.sql', 'generic');
  assert(r4.semanticFindings.some(f => f.rule === 'QG-SEM-004'), 'Suspicious/tautological JOIN condition flagged');
}

// 7. Invalid CTE References
console.log('\n7. Invalid CTE References:');
{
  const r1 = scanner.scan(`
    WITH c1(a, b) AS (SELECT id FROM users)
    SELECT c1.missing_col FROM c1;
  `, 'cte1.sql', 'postgres');
  assert(r1.semanticFindings.some(f => f.rule === 'QG-SEM-005' && f.title.includes('Column Count')), 'CTE column count mismatch flagged');
  assert(r1.semanticFindings.some(f => f.rule === 'QG-SEM-002' && f.desc.includes('missing_col')), 'Unknown CTE column flagged');

  const r2 = scanner.scan(`
    WITH a AS (SELECT * FROM b),
         b AS (SELECT id FROM users)
    SELECT * FROM a;
  `, 'cte2.sql', 'postgres');
  assert(r2.semanticFindings.some(f => f.rule === 'QG-SEM-005' && f.title.includes('Forward')), 'Forward CTE reference flagged');

  const r3 = scanner.scan(`
    WITH unused_cte AS (SELECT id FROM users)
    SELECT id FROM orders;
  `, 'cte3.sql', 'postgres');
  assert(r3.semanticFindings.some(f => f.rule === 'QG-SEM-005' && f.severity === 'LOW'), 'Unused CTE flagged as LOW');
}

// 8. Invalid Subqueries
console.log('\n8. Invalid Subqueries:');
{
  const r1 = scanner.scan('SELECT * FROM users WHERE id = (SELECT id, name FROM admins);', 'sub1.sql', 'postgres');
  assert(r1.semanticFindings.some(f => f.rule === 'QG-SEM-006' && f.title.includes('Multiple Columns')), 'Multi-column scalar subquery flagged');

  const r2 = scanner.scan('SELECT * FROM users WHERE id IN (SELECT id, email FROM admins);', 'sub2.sql', 'postgres');
  assert(r2.semanticFindings.some(f => f.rule === 'QG-SEM-006' && f.title.includes('IN Subquery')), 'Multi-column IN subquery flagged');

  const r3 = scanner.scan('SELECT * FROM (SELECT id FROM users);', 'sub3.sql', 'mysql');
  assert(r3.semanticFindings.some(f => f.rule === 'QG-SEM-006' && f.title.includes('Missing Alias')), 'Unaliased derived table flagged in MySQL');

  const r4 = scanner.scan('SELECT id, name FROM users UNION SELECT id FROM admins;', 'sub4.sql', 'generic');
  assert(r4.semanticFindings.some(f => f.rule === 'QG-SEM-006' && f.title.includes('UNION')), 'UNION column count mismatch flagged');
}

// 9. Data Type Mismatches & Invalid Functions
console.log('\n9. Data Type Mismatches & Invalid Functions:');
{
  const r1 = scanner.scan("SELECT SUM('hello'), COUNTT(*) FROM users WHERE name LIKE 123;", 'tm1.sql', 'generic');
  assert(r1.semanticFindings.some(f => f.rule === 'QG-SEM-008' && f.title.includes('Numeric Aggregate')), "SUM('hello') flagged as type mismatch");
  assert(r1.semanticFindings.some(f => f.rule === 'QG-SEM-007' && f.desc.includes('COUNTT')), 'Unknown function COUNTT flagged');
  assert(r1.semanticFindings.some(f => f.rule === 'QG-SEM-008' && f.title.includes('LIKE')), 'Numeric LIKE pattern flagged');

  const r2 = scanner.scan(`
    CREATE TABLE items (id INT, price NUMERIC);
    INSERT INTO items (id, price) VALUES ('not_a_number', 10);
  `, 'tm2.sql', 'postgres');
  assert(r2.semanticFindings.some(f => f.rule === 'QG-SEM-008' && f.title.includes('Column Type Mismatch')), 'Schema-backed INSERT type mismatch flagged');

  const r3 = scanner.scan('SELECT COALESCE(id) FROM users;', 'fn1.sql', 'generic');
  assert(r3.semanticFindings.some(f => f.rule === 'QG-SEM-007' && f.severity === 'HIGH'), 'Wrong function argument count flagged');
}

// 10. Dialect-Specific Validation (SQLite, MySQL, PostgreSQL, Generic)
console.log('\n10. Dialect-Specific Validation:');
{
  const pgRes = scanner.scan("SELECT `id` FROM users WHERE name ILIKE '%a%' LIMIT 0, 10;", 'pg.sql', 'postgres');
  assert(pgRes.semanticFindings.some(f => f.rule === 'QG-DIA-001' && f.desc.includes('Backtick')), 'PostgreSQL rejects backtick identifiers');
  assert(pgRes.semanticFindings.some(f => f.rule === 'QG-DIA-001' && f.desc.includes('LIMIT')), 'PostgreSQL rejects comma LIMIT syntax');
  assert(!pgRes.semanticFindings.some(f => f.desc.includes('ILIKE')), 'PostgreSQL allows ILIKE');

  const myRes = scanner.scan("SELECT id::INT FROM users FULL OUTER JOIN orders ON users.id = orders.user_id WHERE name ILIKE '%a%';", 'my.sql', 'mysql');
  assert(myRes.semanticFindings.some(f => f.rule === 'QG-DIA-001' && f.desc.includes('::')), 'MySQL rejects :: cast');
  assert(myRes.semanticFindings.some(f => f.rule === 'QG-DIA-001' && f.desc.includes('FULL OUTER JOIN')), 'MySQL rejects FULL OUTER JOIN');
  assert(myRes.semanticFindings.some(f => f.rule === 'QG-DIA-001' && f.desc.includes('ILIKE')), 'MySQL rejects ILIKE');

  const sqRes = scanner.scan("INSERT OR IGNORE INTO logs (id) VALUES (1);", 'sq.sql', 'sqlite');
  assert(!sqRes.semanticFindings.some(f => f.rule === 'QG-DIA-001'), 'SQLite allows INSERT OR IGNORE');

  const orRes = scanner.scan("SELECT id FROM users LIMIT 10;", 'or.sql', 'oracle');
  assert(orRes.semanticFindings.some(f => f.rule === 'QG-DIA-001' && f.desc.includes('LIMIT')), 'Oracle rejects LIMIT');
}

// 11. SQL Injection Patterns (Python + Dynamic SQL)
console.log('\n11. SQL Injection & Suspicious Execution Patterns:');
{
  const p1 = scanner.scan(`
    uid = request.args.get("id")
    q = "SELECT * FROM users WHERE 1=1"
    q += " AND id = " + uid
    cursor.execute(q)
  `, 'aug.py', 'generic');
  assert(p1.securityFindings.some(f => f.rule === 'QG-SQL-001' && f.severity === 'CRITICAL'), '+= dynamic SQL concatenation with taint detected as CRITICAL');

  const p2 = scanner.scan(`
    def get_user(uid):
        cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
  `, 'fn_param.py', 'generic');
  assert(p2.securityFindings.some(f => f.rule === 'QG-SQL-004' && f.severity === 'HIGH'), 'Direct f-string in sink without local source flagged as QG-SQL-004 HIGH');

  const p3 = scanner.scan(`
    name = input("Name:")
    q = f"SELECT * FROM users WHERE name = '{name}'"
  `, 'no_sink.py', 'generic');
  assert(p3.securityFindings.some(f => f.rule === 'QG-SQL-002' && f.severity === 'HIGH'), 'Tainted SQL construction without sink flagged as QG-SQL-002 HIGH');

  const p4 = scanner.scan(`
    cursor.execute(unknown_query_var)
  `, 'opaque.py', 'generic');
  assert(p4.securityFindings.some(f => f.rule === 'QG-SQL-003' && f.severity === 'LOW'), 'Opaque variable in execute() flagged as suspicious unverified pattern');
}

// 12. False-Positive Reduction & Incomplete Validation Transparency
console.log('\n12. False-Positive Reduction & Incomplete Validation:');
{
  const fp1 = scanner.scan(`
    uid = int(request.args.get("id"))
    query = "SELECT * FROM users WHERE id = %s"
    cursor.execute(query, (uid,))
  `, 'sanitized.py', 'postgres');
  assert(fp1.securityFindings.length === 0, 'Parameterized query with int() cast has 0 security false positives');
  assert(fp1.syntaxErrors.length === 0, 'Parameterized %s query has 0 syntax false positives');

  const fp2 = scanner.scan(`
    # SELECT FROM broken_comment_sql
    query = "SELECT " + "id, name " + "FROM users"
    cursor.execute(query)
  `, 'const_concat.py', 'generic');
  assert(fp2.securityFindings.length === 0, 'Constant-only string concatenation + Python comment produce 0 security/syntax false positives');
  assert(fp2.syntaxErrors.length === 0, 'Python comment SQL ignored by SQL parser');

  const fp3 = scanner.scan(`
    query = "SELECT LEFT(name, 3) AS prefix FROM users WHERE id = %(uid)s"
    cursor.execute(query, {"uid": 1})
  `, 'pyformat.py', 'postgres');
  assert(fp3.syntaxErrors.length === 0 && fp3.securityFindings.length === 0, 'LEFT() function call and %(uid)s pyformat placeholder parse cleanly');

  const fp4 = scanner.scan('SELECT id FROM users;', 'noschema.sql', 'generic');
  assert(fp4.validationComplete === false, 'Query without DDL schema marks validationComplete=false');
  const mockContainer = { innerHTML: '' };
  renderSingleResults(fp4, mockContainer);
  assert(mockContainer.innerHTML.includes('Partial (Static Only)'), 'UI explicitly marks score as Partial (Static Only) when validation is incomplete');
}

console.log('\n====================================================');
console.log(`Results: ${passed}/${total} assertions passed.`);
console.log('====================================================');

if (passed !== total) {
  process.exit(1);
}
