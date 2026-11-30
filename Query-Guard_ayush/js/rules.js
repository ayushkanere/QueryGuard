/**
 * QueryGuard — Security Rules & Severity Scoring Definitions
 * Contains rule catalog, severity definitions, safe fix generators, and security scoring formulas.
 */

export const RULES = {
  'QG-SQL-001': {
    id: 'QG-SQL-001',
    severity: 'CRITICAL',
    title: 'Confirmed SQL Injection Vulnerability',
    description: 'User-controlled input reaches database execution sink via unsafe dynamic string formatting.',
    deduction: 35
  },
  'QG-SQL-002': {
    id: 'QG-SQL-002',
    severity: 'HIGH',
    title: 'Tainted SQL Interpolation',
    description: 'Tainted or user-influenced variable interpolated into SQL statement.',
    deduction: 20
  },
  'QG-SQL-003': {
    id: 'QG-SQL-003',
    severity: 'MEDIUM',
    title: 'Dynamic SQL Construction with Unknown Origin',
    description: 'Dynamic SQL query constructed with unconfirmed input origin.',
    deduction: 10
  },
  'QG-SQL-004': {
    id: 'QG-SQL-004',
    severity: 'HIGH',
    title: 'Unsafe String Formatting in SQL',
    description: 'Unsafe string formatting used for SQL creation.',
    deduction: 20
  },
  'QG-SQL-005': {
    id: 'QG-SQL-005',
    severity: 'INFO',
    title: 'Safe Parameterized Query',
    description: 'Parameterized query detected (cursor.execute(query, (params,))). Untrusted input safely bound.',
    deduction: 0
  },
  'QG-SQL-006': {
    id: 'QG-SQL-006',
    severity: 'INFO',
    title: 'Constant SQL Query',
    description: 'Constant SQL query detected without dynamic input.',
    deduction: 0
  },
  'QG-SQL-007': {
    id: 'QG-SQL-007',
    severity: 'INFO',
    title: 'Plain SQL Query Structure',
    description: 'Plain SQL structure detected without untrusted input flow.',
    deduction: 0
  },
  'QG-SYN-001': {
    id: 'QG-SYN-001',
    severity: 'ERROR',
    title: 'SQL Syntax Error — Invalid Token',
    description: 'Unexpected token or invalid operator in SQL statement grammar.'
  },
  'QG-SYN-002': {
    id: 'QG-SYN-002',
    severity: 'ERROR',
    title: 'SQL Syntax Error — Unbalanced Punctuation',
    description: 'Unbalanced or missing parenthesis/punctuation in SQL clause.'
  },
  'QG-SYN-003': {
    id: 'QG-SYN-003',
    severity: 'ERROR',
    title: 'SQL Syntax Error — Missing Keyword',
    description: 'Incomplete or missing keyword in SQL clause structure.'
  },
  'QG-SYN-004': {
    id: 'QG-SYN-004',
    severity: 'ERROR',
    title: 'SQL Syntax Error — Missing Identifier',
    description: 'Missing identifier, alias, or table name in SQL expression.'
  },
  'QG-SYN-005': {
    id: 'QG-SYN-005',
    severity: 'ERROR',
    title: 'SQL Syntax Error — Invalid Statement Structure',
    description: 'Invalid statement family structure or unexpected statement start.'
  }
};

export const SEVERITY_WEIGHTS = {
  CRITICAL: 35,
  HIGH: 20,
  MEDIUM: 10,
  LOW: 5,
  INFO: 0
};

/**
 * Calculates security score (0-100) based on severity deductions
 * @param {Array} securityFindings
 * @returns {{score: number, breakdown: string}}
 */
export function calculateScore(securityFindings) {
  let score = 100;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;

  securityFindings.forEach(f => {
    score -= SEVERITY_WEIGHTS[f.severity] || 0;
    if (f.severity === 'CRITICAL') criticalCount++;
    if (f.severity === 'HIGH') highCount++;
    if (f.severity === 'MEDIUM') mediumCount++;
  });

  score = Math.max(0, Math.min(100, Math.round(score)));

  let breakdown = `Base score: 100. Deductions: ${100 - score} pts (${criticalCount} Critical, ${highCount} High, ${mediumCount} Medium).`;
  if (score === 100) {
    breakdown = 'Perfect security score (100/100). No actionable SQL injection risks detected.';
  }

  return { score, breakdown };
}

/**
 * Generates recommended safe parameterized query replacement
 * @param {object} sqlInfo
 * @param {string} varName
 * @returns {string}
 */
export function generateFixSuggestion(sqlInfo, varName) {
  return `# Safe Parameterized Query Refactoring Example:
query = "SELECT * FROM table WHERE column = %s"
cursor.execute(query, (${varName},))`;
}
