/**
 * QueryGuard — Security, Syntax, Semantic & Dialect Rules + Scoring Definitions
 * Contains rule catalog, severity definitions, safe fix generators, and scoring formulas.
 */

export const RULES = {
  // Security Rules
  'QG-SQL-001': {
    id: 'QG-SQL-001',
    category: 'SECURITY',
    severity: 'CRITICAL',
    title: 'Confirmed SQL Injection Vulnerability',
    description: 'User-controlled input reaches database execution sink via unsafe dynamic string formatting.',
    deduction: 35
  },
  'QG-SQL-002': {
    id: 'QG-SQL-002',
    category: 'SECURITY',
    severity: 'HIGH',
    title: 'Tainted SQL Interpolation',
    description: 'Tainted or user-influenced variable interpolated into SQL statement.',
    deduction: 20
  },
  'QG-SQL-003': {
    id: 'QG-SQL-003',
    category: 'SECURITY',
    severity: 'MEDIUM',
    title: 'Dynamic SQL Construction with Unknown Origin',
    description: 'Dynamic SQL query constructed with unconfirmed input origin.',
    deduction: 10
  },
  'QG-SQL-004': {
    id: 'QG-SQL-004',
    category: 'SECURITY',
    severity: 'HIGH',
    title: 'Unsafe String Formatting in SQL Execution',
    description: 'Unsafe string formatting or suspicious execution pattern used for SQL creation.',
    deduction: 20
  },
  'QG-SQL-005': {
    id: 'QG-SQL-005',
    category: 'INFO',
    severity: 'INFO',
    title: 'Safe Parameterized Query',
    description: 'Parameterized query detected (cursor.execute(query, (params,))). Untrusted input safely bound.',
    deduction: 0
  },
  'QG-SQL-006': {
    id: 'QG-SQL-006',
    category: 'INFO',
    severity: 'INFO',
    title: 'Constant SQL Query',
    description: 'Constant SQL query detected without dynamic input.',
    deduction: 0
  },
  'QG-SQL-007': {
    id: 'QG-SQL-007',
    category: 'INFO',
    severity: 'INFO',
    title: 'Plain SQL Query Structure',
    description: 'Plain SQL structure detected without untrusted input flow.',
    deduction: 0
  },

  // Syntax Rules
  'QG-SYN-001': {
    id: 'QG-SYN-001',
    category: 'SYNTAX',
    severity: 'HIGH',
    title: 'SQL Syntax Error — Invalid Token or Clause',
    description: 'Unexpected token, invalid operator, or trailing garbage in SQL statement grammar.',
    deduction: 20
  },
  'QG-SYN-002': {
    id: 'QG-SYN-002',
    category: 'SYNTAX',
    severity: 'HIGH',
    title: 'SQL Syntax Error — Unbalanced Punctuation or Literal',
    description: 'Unbalanced parenthesis, unterminated string/comment, or missing punctuation in SQL clause.',
    deduction: 20
  },
  'QG-SYN-003': {
    id: 'QG-SYN-003',
    category: 'SYNTAX',
    severity: 'HIGH',
    title: 'SQL Syntax Error — Missing Keyword',
    description: 'Incomplete or missing keyword in SQL clause structure.',
    deduction: 20
  },
  'QG-SYN-004': {
    id: 'QG-SYN-004',
    category: 'SYNTAX',
    severity: 'HIGH',
    title: 'SQL Syntax Error — Missing Identifier',
    description: 'Missing identifier, alias, or table name in SQL expression.',
    deduction: 20
  },
  'QG-SYN-005': {
    id: 'QG-SYN-005',
    category: 'SYNTAX',
    severity: 'HIGH',
    title: 'SQL Syntax Error — Invalid Statement Structure',
    description: 'Invalid statement family structure or unexpected statement start.',
    deduction: 20
  },

  // Semantic Rules
  'QG-SEM-001': {
    id: 'QG-SEM-001',
    category: 'SEMANTIC',
    severity: 'HIGH',
    title: 'Invalid Table Reference',
    description: 'Referenced table does not exist in the known schema or CTE scope.',
    deduction: 20
  },
  'QG-SEM-002': {
    id: 'QG-SEM-002',
    category: 'SEMANTIC',
    severity: 'HIGH',
    title: 'Invalid or Ambiguous Column Reference',
    description: 'Column reference uses an unknown table/alias, does not exist in scope, or is ambiguous.',
    deduction: 20
  },
  'QG-SEM-003': {
    id: 'QG-SEM-003',
    category: 'SEMANTIC',
    severity: 'HIGH',
    title: 'Invalid GROUP BY or Aggregate Usage',
    description: 'Non-aggregated column missing from GROUP BY, nested aggregate, or aggregate in WHERE clause.',
    deduction: 20
  },
  'QG-SEM-004': {
    id: 'QG-SEM-004',
    category: 'SEMANTIC',
    severity: 'HIGH',
    title: 'Invalid JOIN Relationship or Alias',
    description: 'Duplicate table alias, missing JOIN condition, or invalid ON/USING reference.',
    deduction: 20
  },
  'QG-SEM-005': {
    id: 'QG-SEM-005',
    category: 'SEMANTIC',
    severity: 'HIGH',
    title: 'Invalid CTE Scope or Column Definition',
    description: 'Duplicate CTE, invalid forward/self-reference, CTE column count mismatch, or unused CTE.',
    deduction: 20
  },
  'QG-SEM-006': {
    id: 'QG-SEM-006',
    category: 'SEMANTIC',
    severity: 'HIGH',
    title: 'Invalid Subquery Structure',
    description: 'Scalar/IN subquery column mismatch or missing derived table alias.',
    deduction: 20
  },
  'QG-SEM-007': {
    id: 'QG-SEM-007',
    category: 'SEMANTIC',
    severity: 'MEDIUM',
    title: 'Invalid SQL Function or Argument Count',
    description: 'Unknown/misspelled SQL function or incorrect number of function arguments.',
    deduction: 10
  },
  'QG-SEM-008': {
    id: 'QG-SEM-008',
    category: 'SEMANTIC',
    severity: 'MEDIUM',
    title: 'Data Type Mismatch Warning',
    description: 'Incompatible data types detected in SQL expression, comparison, aggregate, or assignment.',
    deduction: 10
  },

  // Dialect Rules
  'QG-DIA-001': {
    id: 'QG-DIA-001',
    category: 'DIALECT',
    severity: 'HIGH',
    title: 'Dialect-Incompatible Syntax',
    description: 'SQL syntax construct is not supported by the selected SQL dialect.',
    deduction: 20
  },
  'QG-DIA-002': {
    id: 'QG-DIA-002',
    category: 'DIALECT',
    severity: 'MEDIUM',
    title: 'Dialect Portability Warning',
    description: 'Vendor-specific SQL extension detected under Generic SQL or cross-dialect rules.',
    deduction: 10
  },
  'QG-DIA-003': {
    id: 'QG-DIA-003',
    category: 'DIALECT',
    severity: 'MEDIUM',
    title: 'Dialect-Incompatible Function',
    description: 'SQL function is specific to a different database dialect.',
    deduction: 10
  }
};

export const SEVERITY_WEIGHTS = {
  CRITICAL: 35,
  HIGH: 20,
  ERROR: 20,
  MEDIUM: 10,
  LOW: 5,
  INFO: 0
};

/**
 * Calculates overall score (0-100) accounting for security findings, syntax errors,
 * semantic/dialect issues, and validation completeness.
 *
 * @param {Array} securityFindings
 * @param {Array} syntaxErrors
 * @param {Array} semanticFindings
 * @param {{schemaAvailable?: boolean, hasDynamicUnparsedSql?: boolean, queriesDetected?: number}} validationMeta
 * @returns {{score: number, securityScore: number, breakdown: string, validationComplete: boolean, validationNote: string}}
 */
export function calculateScore(securityFindings = [], syntaxErrors = [], semanticFindings = [], validationMeta = {}) {
  let securityScore = 100;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;

  securityFindings.forEach(f => {
    const w = SEVERITY_WEIGHTS[f.severity] || 0;
    securityScore -= w;
    if (f.severity === 'CRITICAL') criticalCount++;
    else if (f.severity === 'HIGH') highCount++;
    else if (f.severity === 'MEDIUM') mediumCount++;
    else if (f.severity === 'LOW') lowCount++;
  });
  securityScore = Math.max(0, Math.min(100, Math.round(securityScore)));

  let overallScore = securityScore;

  // Deduct for syntax errors
  const syntaxCount = syntaxErrors.length;
  syntaxErrors.forEach(err => {
    const sev = err.severity && err.severity !== 'ERROR' ? err.severity : 'HIGH';
    overallScore -= SEVERITY_WEIGHTS[sev] || 20;
  });

  // Deduct for semantic & dialect findings
  let semHigh = 0;
  let semMed = 0;
  let semLow = 0;
  semanticFindings.forEach(f => {
    overallScore -= SEVERITY_WEIGHTS[f.severity] || 0;
    if (f.severity === 'CRITICAL' || f.severity === 'HIGH') semHigh++;
    else if (f.severity === 'MEDIUM') semMed++;
    else if (f.severity === 'LOW') semLow++;
  });

  overallScore = Math.max(0, Math.min(100, Math.round(overallScore)));

  const {
    schemaAvailable = false,
    hasDynamicUnparsedSql = false,
    queriesDetected = 0
  } = validationMeta;

  let validationComplete = true;
  const incompleteReasons = [];

  if (queriesDetected === 0) {
    validationComplete = false;
    incompleteReasons.push('no SQL statements detected');
  } else {
    if (hasDynamicUnparsedSql) {
      validationComplete = false;
      incompleteReasons.push('dynamic SQL string could not be statically parsed');
    }
    if (!schemaAvailable) {
      validationComplete = false;
      incompleteReasons.push('no DDL schema provided for table/column existence verification');
    }
    if (syntaxCount > 0) {
      validationComplete = false;
      incompleteReasons.push('syntax errors prevented full semantic validation');
    }
  }

  // If dynamic SQL prevented syntax/semantic checks and nothing else deducted points, ensure score isn't 100
  if (hasDynamicUnparsedSql && overallScore === 100) {
    overallScore = 90;
  }

  const validationNote = validationComplete
    ? 'Full static, syntax, and schema-backed semantic checks completed'
    : `Partial validation (${incompleteReasons.join('; ')})`;

  let breakdown = '';
  if (overallScore === 100 && validationComplete) {
    breakdown = 'Score: 100/100. Full static security, syntax, and schema-backed semantic checks passed.';
  } else if (overallScore === 100) {
    breakdown = `Static check score: 100/100 (${validationNote}). Does not guarantee runtime or schema correctness.`;
  } else {
    breakdown = `Score: ${overallScore}/100. Security: ${criticalCount} Critical, ${highCount} High, ${mediumCount} Medium, ${lowCount} Low. Syntax: ${syntaxCount} Error(s). Semantic/Dialect: ${semHigh} High, ${semMed} Medium, ${semLow} Low. ${validationNote}.`;
  }

  return {
    score: overallScore,
    securityScore,
    breakdown,
    validationComplete,
    validationNote
  };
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
