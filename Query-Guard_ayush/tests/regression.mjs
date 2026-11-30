/**
 * QueryGuard — Automated Regression & Unit Test Suite
 * Tests all modules, 12 test samples, syntax errors, scoring formulas, and HTML rendering.
 */

import { SAMPLES } from '../js/samples.js';
import { Scanner } from '../js/scanner.js';
import { SqlLexer } from '../js/tokenizer.js';
import { SqlParser } from '../js/parser.js';
import { renderFindingCard, renderSyntaxErrorCard } from '../js/findings.js';
import { renderDataFlowTrace, escapeHtml } from '../js/dataflow.js';

console.log('====================================================');
console.log('       QueryGuard Automated Regression Tests        ');
console.log('====================================================\n');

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

// 1. Test All 12 Built-in Samples
console.log('1. Testing Built-in Test Suite Samples:');
for (const [key, code] of Object.entries(SAMPLES)) {
  const result = scanner.scan(code, `${key}.py`, 'generic');

  if (key.startsWith('safe_') || key === 'college_sql') {
    assert(result.securityFindings.length === 0, `Sample '${key}' marked safe (0 vulnerabilities)`);
    assert(result.score === 100, `Sample '${key}' receives 100/100 score`);
    assert(result.informationalResults.length > 0, `Sample '${key}' generates informational safe query card`);
  } else {
    assert(result.securityFindings.length > 0, `Sample '${key}' correctly flags vulnerability`);
    assert(result.securityFindings[0].severity === 'CRITICAL', `Sample '${key}' severity classified as CRITICAL`);
    assert(result.securityFindings[0].rule === 'QG-SQL-001', `Sample '${key}' mapped to rule QG-SQL-001`);
    assert(result.score <= 65, `Sample '${key}' score deducted appropriately (<= 65)`);
    assert(result.securityFindings[0].dataFlow.length >= 2, `Sample '${key}' data-flow timeline generated (>= 2 steps)`);
  }
}

// 2. Test Syntax Error Parsing
console.log('\n2. Testing SQL Syntax Grammar & Parsing:');
const badSql = 'SELECT FROM table WHERE id = 1';
const lexer = new SqlLexer(badSql);
const tokens = lexer.tokenize();
const parser = new SqlParser(tokens, badSql, 'generic');
const parseResult = parser.parse();
assert(parseResult.errors.length > 0, 'Malformed SQL produces syntax errors');
assert(parseResult.errors[0].rule.startsWith('QG-SYN'), 'Error rule mapped to QG-SYN category');

// 3. Test HTML Rendering & Sanitization
console.log('\n3. Testing Findings & DataFlow HTML Rendering:');
assert(escapeHtml('<script>alert("xss")</script>') === '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;', 'escapeHtml prevents XSS');

const sampleTrace = [
  { type: 'source', label: 'Untrusted Input Source', detail: 'username = input()', line: 1 },
  { type: 'sink', label: 'Database Execution Sink', detail: 'cursor.execute(query)', line: 3 }
];
const traceHtml = renderDataFlowTrace(sampleTrace);
assert(traceHtml.includes('df-step') && traceHtml.includes('df-icon source'), 'renderDataFlowTrace generates valid timeline DOM');

const sampleFinding = {
  rule: 'QG-SQL-001',
  severity: 'CRITICAL',
  status: 'VULNERABLE',
  confidence: 'HIGH',
  title: 'Confirmed SQL Injection Vulnerability',
  desc: 'Untrusted input flows into dynamic SQL.',
  securityImpact: 'High (SQL Injection Risk)',
  scoreDeduction: 35,
  line: 3,
  snippet: 'cursor.execute(query)',
  fix: 'cursor.execute("SELECT ... %s", (val,))',
  dataFlow: sampleTrace
};
const cardHtml = renderFindingCard(sampleFinding);
assert(cardHtml.includes('finding-card sev-CRITICAL') && cardHtml.includes('QG-SQL-001'), 'renderFindingCard generates complete card HTML');

console.log('\n====================================================');
console.log(`Results: ${passed}/${total} assertions passed successfully.`);
console.log('====================================================');

if (passed !== total) {
  process.exit(1);
}
