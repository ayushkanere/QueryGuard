/**
 * QueryGuard — SQL Semantic, Schema, Aggregate, JOIN, CTE, Subquery & Type Analyzer
 * Performs static semantic validation on parsed SQL ASTs without executing SQL.
 */

const AGGREGATE_FUNCTIONS = new Set([
  'COUNT', 'SUM', 'AVG', 'MIN', 'MAX',
  'GROUP_CONCAT', 'STRING_AGG', 'ARRAY_AGG', 'LISTAGG',
  'STDDEV', 'STDDEV_POP', 'STDDEV_SAMP', 'VARIANCE', 'VAR_POP', 'VAR_SAMP',
  'MEDIAN', 'JSON_AGG', 'JSONB_AGG'
]);

const NUMERIC_AGGREGATES = new Set(['SUM', 'AVG', 'STDDEV', 'STDDEV_POP', 'STDDEV_SAMP', 'VARIANCE', 'MEDIAN']);

// Function registry: name -> { min, max, dialects (null = universal), numericOnlyArg0? }
const FUNCTION_REGISTRY = {
  // Aggregates
  COUNT: { min: 1, max: 1, dialects: null },
  SUM: { min: 1, max: 1, dialects: null },
  AVG: { min: 1, max: 1, dialects: null },
  MIN: { min: 1, max: 1, dialects: null },
  MAX: { min: 1, max: 1, dialects: null },
  ARRAY_AGG: { min: 1, max: 1, dialects: ['postgres', 'generic'] },
  STRING_AGG: { min: 2, max: 2, dialects: ['postgres'] },
  GROUP_CONCAT: { min: 1, max: 2, dialects: ['mysql', 'sqlite'] },
  LISTAGG: { min: 1, max: 2, dialects: ['oracle'] },
  JSON_AGG: { min: 1, max: 1, dialects: ['postgres'] },
  JSONB_AGG: { min: 1, max: 1, dialects: ['postgres'] },
  STDDEV: { min: 1, max: 1, dialects: ['mysql', 'postgres', 'oracle'] },
  VARIANCE: { min: 1, max: 1, dialects: ['mysql', 'postgres', 'oracle'] },
  MEDIAN: { min: 1, max: 1, dialects: ['oracle'] },

  // String Functions
  LOWER: { min: 1, max: 1, dialects: null },
  UPPER: { min: 1, max: 1, dialects: null },
  TRIM: { min: 1, max: 2, dialects: null },
  LTRIM: { min: 1, max: 2, dialects: null },
  RTRIM: { min: 1, max: 2, dialects: null },
  LENGTH: { min: 1, max: 1, dialects: ['mysql', 'postgres', 'sqlite', 'oracle', 'generic'] },
  CHAR_LENGTH: { min: 1, max: 1, dialects: ['mysql', 'postgres', 'generic'] },
  SUBSTR: { min: 2, max: 3, dialects: null },
  SUBSTRING: { min: 2, max: 3, dialects: ['mysql', 'postgres', 'generic'] },
  REPLACE: { min: 3, max: 3, dialects: null },
  CONCAT: { min: 1, max: 99, dialects: ['mysql', 'postgres', 'oracle', 'generic'] },
  CONCAT_WS: { min: 2, max: 99, dialects: ['mysql', 'postgres'] },
  LEFT: { min: 2, max: 2, dialects: ['mysql', 'postgres', 'generic'] },
  RIGHT: { min: 2, max: 2, dialects: ['mysql', 'postgres', 'generic'] },
  INSTR: { min: 2, max: 4, dialects: ['mysql', 'sqlite', 'oracle'] },
  SPLIT_PART: { min: 3, max: 3, dialects: ['postgres'] },

  // Numeric & Math Functions
  ABS: { min: 1, max: 1, dialects: null },
  ROUND: { min: 1, max: 2, dialects: null },
  CEIL: { min: 1, max: 1, dialects: null },
  CEILING: { min: 1, max: 1, dialects: ['mysql', 'postgres', 'generic'] },
  FLOOR: { min: 1, max: 1, dialects: null },
  MOD: { min: 2, max: 2, dialects: ['mysql', 'postgres', 'oracle', 'generic'] },
  POWER: { min: 2, max: 2, dialects: null },
  SQRT: { min: 1, max: 1, dialects: null },

  // Conditional & Null Handling
  COALESCE: { min: 2, max: 99, dialects: null },
  NULLIF: { min: 2, max: 2, dialects: null },
  IFNULL: { min: 2, max: 2, dialects: ['mysql', 'sqlite'] },
  NVL: { min: 2, max: 2, dialects: ['oracle'] },
  NVL2: { min: 3, max: 3, dialects: ['oracle'] },
  DECODE: { min: 3, max: 99, dialects: ['oracle'] },
  IF: { min: 3, max: 3, dialects: ['mysql', 'sqlite'] },
  IIF: { min: 3, max: 3, dialects: ['sqlite'] },
  ISNULL: { min: 1, max: 2, dialects: ['mysql'] },
  GREATEST: { min: 2, max: 99, dialects: null },
  LEAST: { min: 2, max: 99, dialects: null },

  // Date/Time Functions
  NOW: { min: 0, max: 1, dialects: ['mysql', 'postgres'] },
  CURRENT_DATE: { min: 0, max: 0, dialects: null },
  CURRENT_TIME: { min: 0, max: 1, dialects: null },
  CURRENT_TIMESTAMP: { min: 0, max: 1, dialects: null },
  DATE: { min: 1, max: 99, dialects: null },
  DATETIME: { min: 1, max: 99, dialects: ['sqlite'] },
  STRFTIME: { min: 2, max: 99, dialects: ['sqlite'] },
  DATE_FORMAT: { min: 2, max: 2, dialects: ['mysql'] },
  TO_CHAR: { min: 1, max: 3, dialects: ['postgres', 'oracle'] },
  TO_DATE: { min: 1, max: 2, dialects: ['postgres', 'oracle'] },
  SYSDATE: { min: 0, max: 0, dialects: ['oracle'] },
  EXTRACT: { min: 1, max: 2, dialects: ['mysql', 'postgres', 'oracle', 'generic'] },
  YEAR: { min: 1, max: 1, dialects: ['mysql'] },
  MONTH: { min: 1, max: 1, dialects: ['mysql'] },
  DAY: { min: 1, max: 1, dialects: ['mysql'] },

  // JSON & Window Functions
  JSON_EXTRACT: { min: 2, max: 99, dialects: ['mysql', 'sqlite'] },
  JSON_OBJECT: { min: 0, max: 99, dialects: ['mysql', 'sqlite', 'postgres', 'oracle'] },
  ROW_NUMBER: { min: 0, max: 0, dialects: null },
  RANK: { min: 0, max: 0, dialects: null },
  DENSE_RANK: { min: 0, max: 0, dialects: null },
  NTILE: { min: 1, max: 1, dialects: null },
  LAG: { min: 1, max: 3, dialects: null },
  LEAD: { min: 1, max: 3, dialects: null },
  FIRST_VALUE: { min: 1, max: 1, dialects: null },
  LAST_VALUE: { min: 1, max: 1, dialects: null }
};

export class SqlSemanticAnalyzer {
  constructor(sqlSource, dialect = 'generic', externalSchema = null) {
    this.sqlSource = sqlSource || '';
    this.dialect = (dialect || 'generic').toLowerCase();
    this.lines = this.sqlSource.split(/\r?\n/);
    this.findings = [];
    this.schemaTables = new Map(); // lowerTableName -> { name, columns: Map<lowerCol, { name, category, rawType }> }
    this._loadExternalSchema(externalSchema);
  }

  _loadExternalSchema(externalSchema) {
    if (!externalSchema) return;
    const entries = externalSchema instanceof Map
      ? [...externalSchema.entries()]
      : Object.entries(externalSchema);

    for (const [tblName, cols] of entries) {
      const colMap = new Map();
      if (Array.isArray(cols)) {
        cols.forEach(c => {
          if (typeof c === 'string') {
            colMap.set(c.toLowerCase(), { name: c, category: 'OTHER', rawType: 'UNKNOWN' });
          } else if (c && c.name) {
            colMap.set(c.name.toLowerCase(), {
              name: c.name,
              category: this.categorizeSqlType(c.type || c.dataType),
              rawType: c.type || c.dataType || 'UNKNOWN'
            });
          }
        });
      } else if (cols && typeof cols === 'object') {
        for (const [colName, colType] of Object.entries(cols)) {
          colMap.set(colName.toLowerCase(), {
            name: colName,
            category: this.categorizeSqlType(colType),
            rawType: String(colType)
          });
        }
      }
      this.schemaTables.set(tblName.toLowerCase(), { name: tblName, columns: colMap });
    }
  }

  categorizeSqlType(rawType) {
    if (!rawType) return 'OTHER';
    const t = String(rawType).toUpperCase();
    if (/^(INT|INTEGER|BIGINT|SMALLINT|TINYINT|NUMERIC|DECIMAL|FLOAT|DOUBLE|REAL|NUMBER|SERIAL|BIGSERIAL)/.test(t)) {
      return 'NUMBER';
    }
    if (/^(VARCHAR|VARCHAR2|CHAR|TEXT|CLOB|NVARCHAR|NCHAR)/.test(t)) {
      return 'STRING';
    }
    if (/^(BOOL|BOOLEAN|BIT)/.test(t)) {
      return 'BOOLEAN';
    }
    if (/^(DATE|DATETIME|TIMESTAMP|TIME)/.test(t)) {
      return 'DATE';
    }
    if (/^(JSON|JSONB)/.test(t)) {
      return 'JSON';
    }
    return 'OTHER';
  }

  analyze(statements) {
    if (!statements || statements.length === 0) {
      return { findings: [], schemaAvailable: this.schemaTables.size > 0 };
    }

    // Pass 1: Register all CREATE TABLE statements into schema
    statements.forEach(stmt => this.registerDDL(stmt));
    const schemaAvailable = this.schemaTables.size > 0;

    // Pass 2: Validate all statements semantically
    statements.forEach(stmt => {
      this.analyzeStatement(stmt, new Map(), []);
    });

    return {
      findings: this.findings,
      schemaAvailable
    };
  }

  registerDDL(stmt) {
    if (!stmt) return;
    if (stmt.type === 'CREATE_TABLE_STATEMENT' && stmt.tableName) {
      const colMap = new Map();
      (stmt.columns || []).forEach(c => {
        colMap.set(c.name.toLowerCase(), {
          name: c.name,
          category: this.categorizeSqlType(c.dataType),
          rawType: c.dataType
        });
      });
      this.schemaTables.set(stmt.tableName.toLowerCase(), {
        name: stmt.tableName,
        columns: colMap
      });
    }
  }

  addFinding({ rule, category = 'SEMANTIC', severity, title, desc, line = 1, column = 1, fix = null }) {
    const snippetLine = this.lines[line - 1] || '';
    const caret = ' '.repeat(Math.max(0, column - 1)) + '^';
    const statusMap = {
      CRITICAL: 'CRITICAL',
      HIGH: category === 'DIALECT' ? 'DIALECT ERROR' : 'SEMANTIC ERROR',
      MEDIUM: category === 'DIALECT' ? 'DIALECT WARNING' : 'SEMANTIC WARNING',
      LOW: 'ADVISORY',
      INFO: 'INFO'
    };
    const weights = { CRITICAL: 35, HIGH: 20, MEDIUM: 10, LOW: 5, INFO: 0 };

    this.findings.push({
      rule,
      category,
      severity,
      status: statusMap[severity] || 'WARNING',
      confidence: severity === 'LOW' ? 'MEDIUM' : 'HIGH',
      title,
      desc: `${desc} (Line ${line}, Col ${column})`,
      securityImpact: 'None (SQL Correctness / Semantics)',
      scoreDeduction: weights[severity] || 0,
      line,
      column,
      snippet: snippetLine ? `${snippetLine}\n${caret}` : '',
      fix,
      dataFlow: [
        {
          type: severity === 'LOW' ? 'propagation' : 'construction',
          label: `${category === 'DIALECT' ? 'Dialect' : 'Semantic'} Validation`,
          detail: `Line ${line}, Col ${column}: ${title}`,
          line
        }
      ]
    });
  }

  analyzeStatement(stmt, cteMap, outerScopes) {
    if (!stmt) return null;

    switch (stmt.type) {
      case 'WITH_STATEMENT':
        return this.analyzeWithStatement(stmt, cteMap, outerScopes);
      case 'SELECT_STATEMENT':
        return this.analyzeSelectStatement(stmt, cteMap, outerScopes, false);
      case 'INSERT_STATEMENT':
        return this.analyzeInsertStatement(stmt, cteMap, outerScopes);
      case 'UPDATE_STATEMENT':
        return this.analyzeUpdateStatement(stmt, cteMap, outerScopes);
      case 'DELETE_STATEMENT':
        return this.analyzeDeleteStatement(stmt, cteMap, outerScopes);
      default:
        return null;
    }
  }

  analyzeWithStatement(stmt, parentCteMap, outerScopes) {
    const localCteMap = new Map(parentCteMap);
    const cteUsage = new Map();
    const cteList = stmt.ctes || [];

    for (let cteIdx = 0; cteIdx < cteList.length; cteIdx++) {
      const cte = cteList[cteIdx];
      const lowerName = (cte.name || '').toLowerCase();
      if (!lowerName) continue;

      const laterCteNames = new Set(
        cteList.slice(cteIdx + 1).map(c => (c.name || '').toLowerCase()).filter(Boolean)
      );

      if (localCteMap.has(lowerName)) {
        this.addFinding({
          rule: 'QG-SEM-005',
          severity: 'HIGH',
          title: 'Duplicate CTE Name',
          desc: `CTE '${cte.name}' is defined more than once in the same WITH clause.`,
          line: cte.line,
          column: cte.column
        });
      }

      // Check for invalid forward/self-reference in non-recursive CTE
      const referencedTables = this.collectTableNamesFromSelect(cte.query);
      for (const ref of referencedTables) {
        const refLower = ref.name.toLowerCase();
        if (refLower === lowerName && !stmt.recursive) {
          this.addFinding({
            rule: 'QG-SEM-005',
            severity: 'HIGH',
            title: 'Self-Referencing Non-Recursive CTE',
            desc: `CTE '${cte.name}' references itself without 'WITH RECURSIVE'.`,
            line: ref.line,
            column: ref.column,
            fix: 'Use WITH RECURSIVE for recursive CTEs.'
          });
        } else if (laterCteNames.has(refLower) && !this.schemaTables.has(refLower)) {
          this.addFinding({
            rule: 'QG-SEM-005',
            severity: 'HIGH',
            title: 'Forward CTE Reference',
            desc: `CTE '${cte.name}' references CTE '${ref.name}' before it is defined.`,
            line: ref.line,
            column: ref.column,
            fix: `Declare '${ref.name}' before '${cte.name}' in the WITH clause.`
          });
        }
      }

      // If recursive, register shell before analyzing body so self-ref resolves
      if (stmt.recursive) {
        const preCols = new Map();
        if (cte.columnList) {
          cte.columnList.forEach(c => preCols.set(c.name.toLowerCase(), { name: c.name, category: 'OTHER' }));
        }
        localCteMap.set(lowerName, {
          name: cte.name,
          columns: preCols,
          columnsClosed: Boolean(cte.columnList)
        });
      }

      const derived = this.analyzeSelectStatement(cte.query, localCteMap, outerScopes, false, cteUsage);

      // Validate explicit CTE column list count
      let finalCols = new Map();
      let columnsClosed = false;

      if (cte.columnList && cte.columnList.length > 0) {
        cte.columnList.forEach(c => finalCols.set(c.name.toLowerCase(), { name: c.name, category: 'OTHER' }));
        columnsClosed = true;
        if (derived && !derived.hasStar && derived.itemCount !== cte.columnList.length) {
          this.addFinding({
            rule: 'QG-SEM-005',
            severity: 'HIGH',
            title: 'CTE Column Count Mismatch',
            desc: `CTE '${cte.name}' declares ${cte.columnList.length} column(s), but its SELECT returns ${derived.itemCount} column(s).`,
            line: cte.line,
            column: cte.column
          });
        }
      } else if (derived) {
        finalCols = derived.columns;
        columnsClosed = derived.columnsClosed;
      }

      localCteMap.set(lowerName, {
        name: cte.name,
        columns: finalCols,
        columnsClosed,
        line: cte.line,
        column: cte.column
      });
      cteUsage.set(lowerName, false);
    }

    const mainRes = this.analyzeStatementWithCteTracking(stmt.mainQuery, localCteMap, outerScopes, cteUsage);

    // Check unused CTEs
    for (const [cteLower, used] of cteUsage.entries()) {
      if (!used) {
        const info = localCteMap.get(cteLower);
        if (info) {
          this.addFinding({
            rule: 'QG-SEM-005',
            severity: 'LOW',
            title: 'Unused CTE Definition',
            desc: `Common Table Expression '${info.name}' is defined in WITH but never referenced.`,
            line: info.line,
            column: info.column
          });
        }
      }
    }

    return mainRes;
  }

  analyzeStatementWithCteTracking(stmt, cteMap, outerScopes, cteUsage) {
    if (!stmt) return null;
    if (stmt.type === 'SELECT_STATEMENT') {
      return this.analyzeSelectStatement(stmt, cteMap, outerScopes, false, cteUsage);
    }
    if (stmt.type === 'WITH_STATEMENT') {
      return this.analyzeWithStatement(stmt, cteMap, outerScopes);
    }
    return this.analyzeStatement(stmt, cteMap, outerScopes);
  }

  collectTableNamesFromSelect(sel) {
    const refs = [];
    if (!sel || sel.type !== 'SELECT_STATEMENT') return refs;
    (sel.from || []).forEach(r => {
      if (r.kind === 'TABLE' && r.name) refs.push(r);
    });
    (sel.joins || []).forEach(j => {
      if (j.tableRef && j.tableRef.kind === 'TABLE' && j.tableRef.name) refs.push(j.tableRef);
    });
    return refs;
  }

  analyzeSelectStatement(stmt, cteMap, outerScopes, isSubquery = false, cteUsage = null) {
    if (!stmt) return null;

    const scopeSources = new Map(); // lowerEffectiveName -> { kind, name, columns, columnsClosed, line, column }
    const orderedSources = [];

    const registerSource = (ref) => {
      if (!ref) return null;
      let sourceMeta = {
        kind: ref.kind,
        name: ref.name || '(subquery)',
        alias: ref.alias,
        columns: new Map(),
        columnsClosed: false,
        line: ref.line,
        column: ref.column
      };

      if (ref.kind === 'SUBQUERY') {
        if (!ref.alias) {
          const isStrict = ['mysql', 'postgres', 'generic'].includes(this.dialect);
          this.addFinding({
            rule: 'QG-SEM-006',
            severity: isStrict ? 'HIGH' : 'LOW',
            title: 'Derived Table Missing Alias',
            desc: `Subquery in FROM/JOIN clause has no alias. ${this.dialect.toUpperCase()} requires an explicit alias for derived tables.`,
            line: ref.line,
            column: ref.column,
            fix: 'Add an alias after the subquery, e.g. FROM (SELECT ...) AS sub'
          });
        }
        const subResult = this.analyzeSelectStatement(ref.subquery, cteMap, [...outerScopes, scopeSources], true, cteUsage);
        if (subResult) {
          sourceMeta.columns = subResult.columns;
          sourceMeta.columnsClosed = subResult.columnsClosed;
        }
      } else if (ref.kind === 'TABLE' && ref.name) {
        const lowerName = ref.name.toLowerCase();
        if (cteMap.has(lowerName)) {
          if (cteUsage) cteUsage.set(lowerName, true);
          const cteDef = cteMap.get(lowerName);
          sourceMeta.kind = 'CTE';
          sourceMeta.columns = cteDef.columns;
          sourceMeta.columnsClosed = cteDef.columnsClosed;
        } else if (this.schemaTables.size > 0) {
          if (this.schemaTables.has(lowerName)) {
            const tblDef = this.schemaTables.get(lowerName);
            sourceMeta.columns = tblDef.columns;
            sourceMeta.columnsClosed = true;
          } else {
            const suggestion = this.findClosestName(ref.name, [...this.schemaTables.values()].map(t => t.name));
            this.addFinding({
              rule: 'QG-SEM-001',
              severity: 'HIGH',
              title: 'Invalid Table Reference',
              desc: `Table '${ref.name}' does not exist in the known schema.${suggestion ? ` Did you mean '${suggestion}'?` : ''}`,
              line: ref.line,
              column: ref.column
            });
          }
        }
      }

      const effectiveName = (ref.alias || ref.name || '').toLowerCase();
      if (effectiveName) {
        if (scopeSources.has(effectiveName)) {
          this.addFinding({
            rule: 'QG-SEM-004',
            severity: 'HIGH',
            title: 'Duplicate Table or Alias in Scope',
            desc: `Table name or alias '${ref.alias || ref.name}' appears multiple times in the same FROM/JOIN scope.`,
            line: ref.line,
            column: ref.column,
            fix: 'Assign distinct aliases to each table or join.'
          });
        } else {
          scopeSources.set(effectiveName, sourceMeta);
        }
      }
      orderedSources.push(sourceMeta);
      return { effectiveName, sourceMeta };
    };

    // 1. Register FROM sources
    (stmt.from || []).forEach(ref => registerSource(ref));

    // 2. Register and validate JOINs
    (stmt.joins || []).forEach(join => {
      const joined = registerSource(join.tableRef);
      const needsCondition = !join.natural && join.joinType !== 'CROSS';

      if (needsCondition && !join.onExpr && !join.usingCols) {
        this.addFinding({
          rule: 'QG-SEM-004',
          severity: 'HIGH',
          title: 'Missing JOIN Condition',
          desc: `${join.joinType} JOIN '${join.tableRef ? (join.tableRef.alias || join.tableRef.name) : ''}' is missing an ON or USING condition.`,
          line: join.line,
          column: join.column,
          fix: 'Add ON left_table.col = right_table.col (or use CROSS JOIN if intentional).'
        });
      }

      if (join.onExpr) {
        this.validateExpression(join.onExpr, scopeSources, outerScopes, cteMap, cteUsage, 'ON');

        // Verify ON clause references the newly joined table/alias
        if (joined && joined.effectiveName) {
          const refsInOn = this.collectColumnRefs(join.onExpr);
          const qualifiedRefs = refsInOn.filter(r => r.table);
          const touchesJoined = qualifiedRefs.some(r => r.table.toLowerCase() === joined.effectiveName);

          if (qualifiedRefs.length > 0 && !touchesJoined) {
            this.addFinding({
              rule: 'QG-SEM-004',
              severity: 'MEDIUM',
              title: 'Suspicious JOIN Condition',
              desc: `JOIN ON condition does not reference the joined table/alias '${join.tableRef.alias || join.tableRef.name}'.`,
              line: join.onExpr.line || join.line,
              column: join.onExpr.column || join.column
            });
          } else if (
            join.onExpr.type === 'BINARY_EXPR' &&
            join.onExpr.op === '=' &&
            join.onExpr.left &&
            join.onExpr.right &&
            join.onExpr.left.type === 'COLUMN_REF' &&
            join.onExpr.right.type === 'COLUMN_REF' &&
            (join.onExpr.left.table || '').toLowerCase() === (join.onExpr.right.table || '').toLowerCase() &&
            join.onExpr.left.column.toLowerCase() === join.onExpr.right.column.toLowerCase()
          ) {
            this.addFinding({
              rule: 'QG-SEM-004',
              severity: 'MEDIUM',
              title: 'Tautological JOIN Condition',
              desc: `JOIN condition compares the same column '${join.onExpr.left.table ? join.onExpr.left.table + '.' : ''}${join.onExpr.left.column}' to itself.`,
              line: join.onExpr.line || join.line,
              column: join.onExpr.column || join.column
            });
          }
        }
      }

      if (join.usingCols) {
        join.usingCols.forEach(uc => {
          if (joined && joined.sourceMeta.columnsClosed && !joined.sourceMeta.columns.has(uc.name.toLowerCase())) {
            this.addFinding({
              rule: 'QG-SEM-004',
              severity: 'HIGH',
              title: 'Invalid Column in JOIN USING',
              desc: `Column '${uc.name}' in USING(...) does not exist in joined table '${joined.sourceMeta.name}'.`,
              line: uc.line,
              column: uc.column
            });
          }
        });
      }
    });

    // Build SELECT aliases & output columns map
    const selectAliasSet = new Set();
    const outputColumns = new Map();
    let hasUnexpandedStar = false;

    (stmt.items || []).forEach((item, idx) => {
      if (item.isStar) {
        if (item.starTable) {
          const tblKey = item.starTable.toLowerCase();
          if (scopeSources.size > 0 && !scopeSources.has(tblKey)) {
            this.addFinding({
              rule: 'QG-SEM-002',
              severity: 'HIGH',
              title: 'Unknown Table/Alias in SELECT *',
              desc: `Qualified wildcard '${item.starTable}.*' references an unknown table or alias.`,
              line: item.line,
              column: item.column
            });
          } else if (scopeSources.has(tblKey) && scopeSources.get(tblKey).columnsClosed) {
            for (const [k, v] of scopeSources.get(tblKey).columns.entries()) {
              outputColumns.set(k, v);
            }
          } else {
            hasUnexpandedStar = true;
          }
        } else {
          let allClosed = orderedSources.length > 0 && orderedSources.every(s => s.columnsClosed);
          if (allClosed) {
            orderedSources.forEach(s => {
              for (const [k, v] of s.columns.entries()) outputColumns.set(k, v);
            });
          } else {
            hasUnexpandedStar = true;
          }
        }
      } else {
        if (item.alias) {
          selectAliasSet.add(item.alias.toLowerCase());
          outputColumns.set(item.alias.toLowerCase(), {
            name: item.alias,
            category: this.inferExprType(item.expr, scopeSources, outerScopes)
          });
        } else if (item.expr && item.expr.type === 'COLUMN_REF') {
          outputColumns.set(item.expr.column.toLowerCase(), {
            name: item.expr.column,
            category: this.inferExprType(item.expr, scopeSources, outerScopes)
          });
        } else if (item.expr && item.expr.type === 'FUNCTION_CALL') {
          outputColumns.set(item.expr.name.toLowerCase(), {
            name: item.expr.name,
            category: this.inferExprType(item.expr, scopeSources, outerScopes)
          });
        } else {
          outputColumns.set(`col_${idx + 1}`, { name: `col_${idx + 1}`, category: 'OTHER' });
        }
      }
    });

    // 3. Validate expressions in SELECT, WHERE, GROUP BY, HAVING, ORDER BY
    (stmt.items || []).forEach(item => {
      if (!item.isStar && item.expr) {
        this.validateExpression(item.expr, scopeSources, outerScopes, cteMap, cteUsage, 'SELECT');
      }
    });

    if (stmt.where) {
      this.validateExpression(stmt.where, scopeSources, outerScopes, cteMap, cteUsage, 'WHERE');
    }

    (stmt.groupBy || []).forEach(gbExpr => {
      this.validateExpression(gbExpr, scopeSources, outerScopes, cteMap, cteUsage, 'GROUP_BY', selectAliasSet);
    });

    if (stmt.having) {
      this.validateExpression(stmt.having, scopeSources, outerScopes, cteMap, cteUsage, 'HAVING', selectAliasSet);
    }

    (stmt.orderBy || []).forEach(ob => {
      if (ob.expr) {
        this.validateExpression(ob.expr, scopeSources, outerScopes, cteMap, cteUsage, 'ORDER_BY', selectAliasSet);
      }
    });

    // 4. GROUP BY & Aggregate Validation
    this.validateGroupByAndAggregates(stmt, selectAliasSet);

    // 5. Subquery ORDER BY without LIMIT advisory
    if (isSubquery && stmt.orderBy && stmt.orderBy.length > 0 && !stmt.limit) {
      this.addFinding({
        rule: 'QG-SEM-006',
        severity: 'LOW',
        title: 'ORDER BY Inside Subquery Without LIMIT',
        desc: 'ORDER BY inside a subquery without LIMIT/FETCH is redundant and may be ignored or rejected by the database engine.',
        line: stmt.orderBy[0].line,
        column: stmt.orderBy[0].column
      });
    }

    // 6. Validate UNION / INTERSECT / EXCEPT branches
    (stmt.setOps || []).forEach(setOp => {
      if (setOp.right) {
        const rightMeta = this.analyzeSelectStatement(setOp.right, cteMap, outerScopes, isSubquery, cteUsage);
        if (
          rightMeta &&
          !hasUnexpandedStar &&
          !rightMeta.hasStar &&
          stmt.items.length !== rightMeta.itemCount
        ) {
          this.addFinding({
            rule: 'QG-SEM-006',
            severity: 'HIGH',
            title: `${setOp.op} Column Count Mismatch`,
            desc: `Left query selects ${stmt.items.length} column(s) while right ${setOp.op} query selects ${rightMeta.itemCount} column(s).`,
            line: setOp.line,
            column: setOp.column
          });
        }
      }
    });

    return {
      itemCount: (stmt.items || []).length,
      hasStar: hasUnexpandedStar,
      columns: outputColumns,
      columnsClosed: !hasUnexpandedStar && outputColumns.size > 0
    };
  }

  validateGroupByAndAggregates(stmt, selectAliasSet) {
    // A. Aggregate functions forbidden in WHERE
    if (stmt.where) {
      const whereAggs = this.collectAggregates(stmt.where);
      if (whereAggs.length > 0) {
        const first = whereAggs[0];
        this.addFinding({
          rule: 'QG-SEM-003',
          severity: 'HIGH',
          title: 'Aggregate Function Not Allowed in WHERE Clause',
          desc: `Aggregate function '${first.name}()' cannot be used in a WHERE clause.`,
          line: first.line,
          column: first.column,
          fix: 'Move aggregate conditions into a HAVING clause after GROUP BY.'
        });
      }
    }

    // B. Nested aggregate functions check
    const checkNestedAggs = (expr) => {
      if (!expr) return;
      const aggs = this.collectAggregates(expr);
      aggs.forEach(agg => {
        (agg.args || []).forEach(arg => {
          const inner = this.collectAggregates(arg);
          if (inner.length > 0) {
            this.addFinding({
              rule: 'QG-SEM-003',
              severity: 'HIGH',
              title: 'Nested Aggregate Function Call',
              desc: `Aggregate '${inner[0].name}()' cannot be nested inside '${agg.name}()'.`,
              line: inner[0].line,
              column: inner[0].column,
              fix: 'Compute the inner aggregate in a CTE or subquery first.'
            });
          }
        });
      });
    };

    (stmt.items || []).forEach(item => checkNestedAggs(item.expr));
    if (stmt.having) checkNestedAggs(stmt.having);

    // C. HAVING without GROUP BY and without any aggregate
    const selectHasAggregate = (stmt.items || []).some(item => this.collectAggregates(item.expr).length > 0);
    const havingHasAggregate = stmt.having ? this.collectAggregates(stmt.having).length > 0 : false;
    const hasGroupBy = (stmt.groupBy || []).length > 0;

    if (stmt.having && !hasGroupBy && !selectHasAggregate && !havingHasAggregate) {
      this.addFinding({
        rule: 'QG-SEM-003',
        severity: 'MEDIUM',
        title: 'HAVING Used Without GROUP BY or Aggregates',
        desc: 'HAVING clause is used without GROUP BY or any aggregate function.',
        line: stmt.having.line || stmt.line,
        column: stmt.having.column || stmt.column,
        fix: 'Use WHERE for row-level filtering or add GROUP BY.'
      });
    }

    // D. Unaggregated columns in SELECT / HAVING when GROUP BY or aggregate is present
    if (hasGroupBy || selectHasAggregate) {
      const groupedKeys = new Set();
      (stmt.groupBy || []).forEach(gb => {
        if (gb.type === 'LITERAL' && gb.dataType === 'NUMBER') {
          const posIdx = parseInt(gb.value, 10) - 1;
          const targetItem = (stmt.items || [])[posIdx];
          if (targetItem) {
            this.collectExprKeys(targetItem.expr).forEach(k => groupedKeys.add(k));
            if (targetItem.alias) groupedKeys.add(targetItem.alias.toLowerCase());
          }
        } else {
          this.collectExprKeys(gb).forEach(k => groupedKeys.add(k));
        }
      });

      const isGroupedRef = (colRef) => {
        const colLower = colRef.column.toLowerCase();
        const qualLower = colRef.table ? `${colRef.table.toLowerCase()}.${colLower}` : null;
        if (qualLower && groupedKeys.has(qualLower)) return true;
        if (groupedKeys.has(colLower)) return true;
        // If GROUP BY had qualified t.col and SELECT uses unqualified col (or vice versa when unambiguous)
        if (!colRef.table) {
          for (const k of groupedKeys) {
            if (k.endsWith(`.${colLower}`)) return true;
          }
        }
        return false;
      };

      // Check SELECT items
      (stmt.items || []).forEach(item => {
        if (item.isStar || !item.expr) return;
        const unaggRefs = this.collectNonAggregatedColumnRefs(item.expr);
        unaggRefs.forEach(ref => {
          if (!isGroupedRef(ref)) {
            const sev = this.dialect === 'sqlite' ? 'MEDIUM' : 'HIGH';
            this.addFinding({
              rule: 'QG-SEM-003',
              severity: sev,
              title: 'Column Missing from GROUP BY Clause',
              desc: `Column '${ref.table ? ref.table + '.' : ''}${ref.column}' appears in SELECT without an aggregate function and is not listed in GROUP BY.`,
              line: ref.line,
              column: ref.columnPos || 1,
              fix: `Add '${ref.table ? ref.table + '.' : ''}${ref.column}' to GROUP BY or wrap it in an aggregate function.`
            });
          }
        });
      });

      // Check HAVING non-aggregated columns
      if (stmt.having) {
        const unaggHaving = this.collectNonAggregatedColumnRefs(stmt.having);
        unaggHaving.forEach(ref => {
          const isSelectAlias = !ref.table && selectAliasSet.has(ref.column.toLowerCase());
          if (!isSelectAlias && !isGroupedRef(ref)) {
            const sev = this.dialect === 'sqlite' ? 'MEDIUM' : 'HIGH';
            this.addFinding({
              rule: 'QG-SEM-003',
              severity: sev,
              title: 'Unaggregated Column in HAVING Clause',
              desc: `Column '${ref.table ? ref.table + '.' : ''}${ref.column}' in HAVING must appear in GROUP BY or be used inside an aggregate function.`,
              line: ref.line,
              column: ref.columnPos || 1
            });
          }
        });
      }
    }
  }

  analyzeInsertStatement(stmt, cteMap, outerScopes) {
    const tblName = stmt.tableRef ? stmt.tableRef.name : '';
    const tblLower = tblName.toLowerCase();
    let tableDef = null;

    if (this.schemaTables.size > 0 && tblName && !cteMap.has(tblLower)) {
      if (this.schemaTables.has(tblLower)) {
        tableDef = this.schemaTables.get(tblLower);
      } else {
        this.addFinding({
          rule: 'QG-SEM-001',
          severity: 'HIGH',
          title: 'Invalid Target Table in INSERT',
          desc: `Table '${tblName}' does not exist in the known schema.`,
          line: stmt.tableRef.line,
          column: stmt.tableRef.column
        });
      }
    }

    if (stmt.columns && tableDef) {
      stmt.columns.forEach(c => {
        if (!tableDef.columns.has(c.name.toLowerCase())) {
          this.addFinding({
            rule: 'QG-SEM-002',
            severity: 'HIGH',
            title: 'Invalid Column in INSERT List',
            desc: `Column '${c.name}' does not exist in table '${tableDef.name}'.`,
            line: c.line,
            column: c.column
          });
        }
      });
    }

    (stmt.valuesLists || []).forEach(row => {
      if (stmt.columns && row.length !== stmt.columns.length) {
        this.addFinding({
          rule: 'QG-SEM-002',
          severity: 'HIGH',
          title: 'INSERT Column and Value Count Mismatch',
          desc: `INSERT specifies ${stmt.columns.length} column(s), but VALUES provides ${row.length} expression(s).`,
          line: row[0] ? row[0].line : stmt.line,
          column: row[0] ? row[0].column : stmt.column
        });
      } else if (!stmt.columns && tableDef && tableDef.columns.size > 0 && row.length !== tableDef.columns.size) {
        this.addFinding({
          rule: 'QG-SEM-002',
          severity: 'HIGH',
          title: 'INSERT Value Count Mismatch With Schema',
          desc: `Table '${tableDef.name}' has ${tableDef.columns.size} column(s), but VALUES provides ${row.length} expression(s).`,
          line: row[0] ? row[0].line : stmt.line,
          column: row[0] ? row[0].column : stmt.column
        });
      }

      row.forEach((valExpr, idx) => {
        this.validateExpression(valExpr, new Map(), outerScopes, cteMap, null, 'INSERT_VALUES');
        if (tableDef) {
          const targetColName = stmt.columns
            ? (stmt.columns[idx] ? stmt.columns[idx].name.toLowerCase() : null)
            : [...tableDef.columns.keys()][idx];
          if (targetColName && tableDef.columns.has(targetColName)) {
            const colMeta = tableDef.columns.get(targetColName);
            this.checkValueAgainstColumnType(valExpr, colMeta, valExpr.line || stmt.line, valExpr.column || stmt.column);
          }
        }
      });
    });

    if (stmt.selectQuery) {
      const selMeta = this.analyzeStatement(stmt.selectQuery, cteMap, outerScopes);
      if (stmt.columns && selMeta && !selMeta.hasStar && selMeta.itemCount !== stmt.columns.length) {
        this.addFinding({
          rule: 'QG-SEM-002',
          severity: 'HIGH',
          title: 'INSERT SELECT Column Count Mismatch',
          desc: `INSERT specifies ${stmt.columns.length} column(s), but SELECT returns ${selMeta.itemCount} column(s).`,
          line: stmt.line,
          column: stmt.column
        });
      }
    }
  }

  analyzeUpdateStatement(stmt, cteMap, outerScopes) {
    const scopeSources = new Map();
    const tblName = stmt.tableRef ? stmt.tableRef.name : '';
    const tblLower = tblName.toLowerCase();
    let tableDef = null;

    if (this.schemaTables.size > 0 && tblName && !cteMap.has(tblLower)) {
      if (this.schemaTables.has(tblLower)) {
        tableDef = this.schemaTables.get(tblLower);
        scopeSources.set((stmt.tableRef.alias || tblName).toLowerCase(), {
          kind: 'TABLE',
          name: tableDef.name,
          columns: tableDef.columns,
          columnsClosed: true
        });
      } else {
        this.addFinding({
          rule: 'QG-SEM-001',
          severity: 'HIGH',
          title: 'Invalid Target Table in UPDATE',
          desc: `Table '${tblName}' does not exist in the known schema.`,
          line: stmt.tableRef.line,
          column: stmt.tableRef.column
        });
      }
    }

    (stmt.assignments || []).forEach(assign => {
      if (tableDef && !tableDef.columns.has(assign.column.toLowerCase())) {
        this.addFinding({
          rule: 'QG-SEM-002',
          severity: 'HIGH',
          title: 'Invalid Column in UPDATE SET',
          desc: `Column '${assign.column}' does not exist in table '${tableDef.name}'.`,
          line: assign.line,
          column: assign.columnPos
        });
      }
      if (assign.expr) {
        this.validateExpression(assign.expr, scopeSources, outerScopes, cteMap, null, 'UPDATE_SET');
        if (tableDef && tableDef.columns.has(assign.column.toLowerCase())) {
          this.checkValueAgainstColumnType(assign.expr, tableDef.columns.get(assign.column.toLowerCase()), assign.line, assign.columnPos);
        }
      }
    });

    if (stmt.where) {
      this.validateExpression(stmt.where, scopeSources, outerScopes, cteMap, null, 'WHERE');
    } else {
      this.addFinding({
        rule: 'QG-SEM-004',
        severity: 'LOW',
        title: 'UPDATE Statement Without WHERE Clause',
        desc: `UPDATE on '${tblName}' has no WHERE clause and will modify every row in the table.`,
        line: stmt.line,
        column: stmt.column
      });
    }
  }

  analyzeDeleteStatement(stmt, cteMap, outerScopes) {
    const scopeSources = new Map();
    const tblName = stmt.tableRef ? stmt.tableRef.name : '';
    const tblLower = tblName.toLowerCase();

    if (this.schemaTables.size > 0 && tblName && !cteMap.has(tblLower)) {
      if (this.schemaTables.has(tblLower)) {
        const tableDef = this.schemaTables.get(tblLower);
        scopeSources.set((stmt.tableRef.alias || tblName).toLowerCase(), {
          kind: 'TABLE',
          name: tableDef.name,
          columns: tableDef.columns,
          columnsClosed: true
        });
      } else {
        this.addFinding({
          rule: 'QG-SEM-001',
          severity: 'HIGH',
          title: 'Invalid Target Table in DELETE',
          desc: `Table '${tblName}' does not exist in the known schema.`,
          line: stmt.tableRef.line,
          column: stmt.tableRef.column
        });
      }
    }

    if (stmt.where) {
      this.validateExpression(stmt.where, scopeSources, outerScopes, cteMap, null, 'WHERE');
    } else {
      this.addFinding({
        rule: 'QG-SEM-004',
        severity: 'LOW',
        title: 'DELETE Statement Without WHERE Clause',
        desc: `DELETE FROM '${tblName}' has no WHERE clause and will delete every row in the table.`,
        line: stmt.line,
        column: stmt.column
      });
    }
  }

  validateExpression(expr, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet = new Set()) {
    if (!expr) return;

    switch (expr.type) {
      case 'COLUMN_REF': {
        this.validateColumnRef(expr, scopeSources, outerScopes, context, selectAliasSet);
        break;
      }
      case 'FUNCTION_CALL': {
        this.validateFunctionCall(expr, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        break;
      }
      case 'BINARY_EXPR': {
        this.validateExpression(expr.left, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        this.validateExpression(expr.right, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        this.checkBinaryExprTypeMismatch(expr, scopeSources, outerScopes);
        break;
      }
      case 'UNARY_EXPR': {
        this.validateExpression(expr.expr, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        break;
      }
      case 'CAST_EXPR': {
        this.validateExpression(expr.expr, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        break;
      }
      case 'IS_NULL_EXPR': {
        this.validateExpression(expr.left, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        break;
      }
      case 'LIKE_EXPR': {
        this.validateExpression(expr.left, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        this.validateExpression(expr.right, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        if (expr.right && expr.right.type === 'LITERAL' && expr.right.dataType === 'NUMBER') {
          this.addFinding({
            rule: 'QG-SEM-008',
            severity: 'MEDIUM',
            title: 'Data Type Mismatch in LIKE Pattern',
            desc: `${expr.op} expects a string pattern, but received numeric literal '${expr.right.value}'.`,
            line: expr.right.line,
            column: expr.right.column
          });
        }
        break;
      }
      case 'BETWEEN_EXPR': {
        this.validateExpression(expr.left, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        this.validateExpression(expr.low, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        this.validateExpression(expr.high, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        if (
          expr.low && expr.high &&
          expr.low.type === 'LITERAL' && expr.high.type === 'LITERAL' &&
          expr.low.dataType !== 'NULL' && expr.high.dataType !== 'NULL' &&
          expr.low.dataType !== expr.high.dataType
        ) {
          this.addFinding({
            rule: 'QG-SEM-008',
            severity: 'MEDIUM',
            title: 'Incompatible Types in BETWEEN Bounds',
            desc: `BETWEEN bounds mix ${expr.low.dataType} ('${expr.low.value}') and ${expr.high.dataType} ('${expr.high.value}').`,
            line: expr.line,
            column: expr.column
          });
        }
        break;
      }
      case 'IN_EXPR': {
        this.validateExpression(expr.left, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        if (expr.subquery) {
          const subMeta = this.analyzeSelectStatement(expr.subquery, cteMap, [...outerScopes, scopeSources], true, cteUsage);
          if (subMeta && !subMeta.hasStar && subMeta.itemCount > 1) {
            this.addFinding({
              rule: 'QG-SEM-006',
              severity: 'HIGH',
              title: 'IN Subquery Returns Too Many Columns',
              desc: `IN subquery returns ${subMeta.itemCount} columns, but left-hand expression expects 1 column.`,
              line: expr.line,
              column: expr.column
            });
          }
        } else {
          (expr.items || []).forEach(it => this.validateExpression(it, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet));
        }
        break;
      }
      case 'SUBQUERY_EXPR': {
        const subMeta = this.analyzeSelectStatement(expr.subquery, cteMap, [...outerScopes, scopeSources], true, cteUsage);
        if (subMeta && !subMeta.hasStar && subMeta.itemCount > 1) {
          this.addFinding({
            rule: 'QG-SEM-006',
            severity: 'HIGH',
            title: 'Scalar Subquery Returns Multiple Columns',
            desc: `Scalar subquery returns ${subMeta.itemCount} columns; scalar context requires exactly 1 column.`,
            line: expr.line,
            column: expr.column
          });
        }
        break;
      }
      case 'EXISTS_EXPR': {
        if (expr.subquery) {
          this.analyzeSelectStatement(expr.subquery, cteMap, [...outerScopes, scopeSources], true, cteUsage);
        }
        break;
      }
      case 'CASE_EXPR': {
        if (expr.operand) this.validateExpression(expr.operand, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
        const resultLiteralTypes = new Set();
        (expr.branches || []).forEach(b => {
          this.validateExpression(b.whenExpr, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
          this.validateExpression(b.thenExpr, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
          if (b.thenExpr && b.thenExpr.type === 'LITERAL' && b.thenExpr.dataType !== 'NULL') {
            resultLiteralTypes.add(b.thenExpr.dataType);
          }
        });
        if (expr.elseExpr) {
          this.validateExpression(expr.elseExpr, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
          if (expr.elseExpr.type === 'LITERAL' && expr.elseExpr.dataType !== 'NULL') {
            resultLiteralTypes.add(expr.elseExpr.dataType);
          }
        }
        if (resultLiteralTypes.size > 1) {
          this.addFinding({
            rule: 'QG-SEM-008',
            severity: 'LOW',
            title: 'Mixed Return Types in CASE Expression',
            desc: `CASE branches return mixed literal types (${[...resultLiteralTypes].join(', ')}).`,
            line: expr.line,
            column: expr.column
          });
        }
        break;
      }
      default:
        break;
    }
  }

  validateColumnRef(ref, scopeSources, outerScopes, context, selectAliasSet) {
    const colLower = (ref.column || '').toLowerCase();
    if (!colLower) return;

    if (ref.table) {
      const tblLower = ref.table.toLowerCase();
      let source = scopeSources.get(tblLower);
      if (!source) {
        // Check outer correlated scopes
        for (let i = outerScopes.length - 1; i >= 0; i--) {
          if (outerScopes[i].has(tblLower)) {
            source = outerScopes[i].get(tblLower);
            break;
          }
        }
      }

      if (!source) {
        if (scopeSources.size > 0 || this.schemaTables.size > 0) {
          const available = [...scopeSources.keys()];
          const suggestion = this.findClosestName(ref.table, available);
          this.addFinding({
            rule: 'QG-SEM-002',
            severity: 'HIGH',
            title: 'Invalid Table or Alias Reference',
            desc: `Unknown table or alias '${ref.table}' in '${ref.table}.${ref.column}'.${suggestion ? ` Did you mean '${suggestion}'?` : ''}`,
            line: ref.line,
            column: ref.columnPos || 1
          });
        }
        return;
      }

      if (source.columnsClosed && !source.columns.has(colLower)) {
        const suggestion = this.findClosestName(ref.column, [...source.columns.values()].map(c => c.name));
        this.addFinding({
          rule: 'QG-SEM-002',
          severity: 'HIGH',
          title: 'Invalid Column Reference',
          desc: `Column '${ref.column}' does not exist in '${source.name}'.${suggestion ? ` Did you mean '${suggestion}'?` : ''}`,
          line: ref.line,
          column: ref.columnPos || 1
        });
      }
      return;
    }

    // Unqualified column reference
    if (['ORDER_BY', 'HAVING', 'GROUP_BY'].includes(context) && selectAliasSet.has(colLower)) {
      return;
    }
    if (this.dialect === 'oracle' && (colLower === 'rownum' || colLower === 'sysdate')) {
      return;
    }

    if (scopeSources.size > 0) {
      const sourcesList = [...scopeSources.values()];
      const allClosed = sourcesList.every(s => s.columnsClosed);
      if (allClosed) {
        const matches = sourcesList.filter(s => s.columns.has(colLower));
        if (matches.length === 0) {
          // Check outer correlated scopes before flagging unknown
          const foundInOuter = outerScopes.some(outer => [...outer.values()].some(s => s.columnsClosed && s.columns.has(colLower)));
          if (!foundInOuter) {
            const allCols = sourcesList.flatMap(s => [...s.columns.values()].map(c => c.name));
            const suggestion = this.findClosestName(ref.column, allCols);
            this.addFinding({
              rule: 'QG-SEM-002',
              severity: 'HIGH',
              title: 'Invalid Column Reference',
              desc: `Column '${ref.column}' does not exist in any table in scope.${suggestion ? ` Did you mean '${suggestion}'?` : ''}`,
              line: ref.line,
              column: ref.columnPos || 1
            });
          }
        } else if (matches.length > 1) {
            this.addFinding({
              rule: 'QG-SEM-002',
              severity: 'MEDIUM',
              title: 'Ambiguous Column Reference',
              desc: `Column '${ref.column}' exists in multiple tables in scope (${matches.map(m => m.alias || m.name).join(', ')}). Qualify with table alias.`,
              line: ref.line,
              column: ref.columnPos || 1
            });
        }
      }
    }
  }

  validateFunctionCall(fn, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet) {
    const nameUpper = fn.upperName;
    const spec = FUNCTION_REGISTRY[nameUpper];

    if (!spec) {
      const knownNames = Object.keys(FUNCTION_REGISTRY);
      const suggestion = this.findClosestName(nameUpper, knownNames);
      this.addFinding({
        rule: 'QG-SEM-007',
        severity: 'MEDIUM',
        title: 'Unknown or Non-Standard SQL Function',
        desc: `Function '${fn.name}()' is not a recognized standard or dialect SQL function.${suggestion ? ` Did you mean '${suggestion}()'?` : ''}`,
        line: fn.line,
        column: fn.column
      });
    } else {
      const argCount = (fn.args || []).length;
      if (argCount < spec.min || argCount > spec.max) {
        const expectedText = spec.min === spec.max ? `${spec.min}` : `${spec.min} to ${spec.max}`;
        this.addFinding({
          rule: 'QG-SEM-007',
          severity: 'HIGH',
          title: 'Invalid Function Argument Count',
          desc: `Function '${fn.name}()' expects ${expectedText} argument(s), but received ${argCount}.`,
          line: fn.line,
          column: fn.column
        });
      }

      if (spec.dialects && !spec.dialects.includes(this.dialect)) {
        const isGeneric = this.dialect === 'generic';
        this.addFinding({
          rule: 'QG-DIA-003',
          category: 'DIALECT',
          severity: isGeneric ? 'LOW' : 'HIGH',
          title: `Dialect-Incompatible Function '${fn.name}()'`,
          desc: `'${fn.name}()' is specific to ${spec.dialects.filter(d => d !== 'generic').join('/')} and is not supported in ${this.dialect.toUpperCase()}.`,
          line: fn.line,
          column: fn.column
        });
      }

      if (NUMERIC_AGGREGATES.has(nameUpper) && fn.args && fn.args[0]) {
        const arg0 = fn.args[0];
        if (arg0.type === 'LITERAL' && arg0.dataType === 'STRING') {
          this.addFinding({
            rule: 'QG-SEM-008',
            severity: 'HIGH',
            title: 'Numeric Aggregate Applied to String Literal',
            desc: `Aggregate '${fn.name}()' requires numeric input, but received string literal '${arg0.value}'.`,
            line: arg0.line,
            column: arg0.column
          });
        }
      }
    }

    (fn.args || []).forEach(arg => {
      this.validateExpression(arg, scopeSources, outerScopes, cteMap, cteUsage, context, selectAliasSet);
    });
  }

  checkBinaryExprTypeMismatch(expr, scopeSources, outerScopes) {
    const leftType = this.inferExprType(expr.left, scopeSources, outerScopes);
    const rightType = this.inferExprType(expr.right, scopeSources, outerScopes);

    // Arithmetic on strings
    if (['+', '-', '*', '/', '%'].includes(expr.op)) {
      if ((leftType === 'STRING' && rightType === 'NUMBER') || (leftType === 'NUMBER' && rightType === 'STRING') || (leftType === 'STRING' && rightType === 'STRING' && expr.op !== '+')) {
        this.addFinding({
          rule: 'QG-SEM-008',
          severity: 'MEDIUM',
          title: 'Arithmetic Operator Type Mismatch',
          desc: `Arithmetic operator '${expr.op}' applied between ${leftType} and ${rightType}.`,
          line: expr.line,
          column: expr.column,
          fix: expr.op === '+' ? "Use '||' or CONCAT() for string concatenation." : null
        });
      }
    }

    // Schema column comparison mismatch
    if (['=', '<>', '!=', '<', '>', '<=', '>=', '=='].includes(expr.op)) {
      if ((leftType === 'NUMBER' && rightType === 'STRING') || (leftType === 'STRING' && rightType === 'NUMBER')) {
        this.addFinding({
          rule: 'QG-SEM-008',
          severity: 'MEDIUM',
          title: 'Comparison Data Type Mismatch',
          desc: `Comparison '${expr.op}' compares incompatible types (${leftType} vs ${rightType}).`,
          line: expr.line,
          column: expr.column
        });
      }
    }
  }

  checkValueAgainstColumnType(valExpr, colMeta, line, column) {
    if (!valExpr || !colMeta) return;
    const valType = this.inferExprType(valExpr, new Map(), []);
    if (colMeta.category === 'NUMBER' && valType === 'STRING') {
      this.addFinding({
        rule: 'QG-SEM-008',
        severity: 'MEDIUM',
        title: 'Column Type Mismatch',
        desc: `String literal assigned to numeric column '${colMeta.name}' (${colMeta.rawType}).`,
        line,
        column
      });
    } else if (colMeta.category === 'BOOLEAN' && valType === 'STRING') {
      this.addFinding({
        rule: 'QG-SEM-008',
        severity: 'MEDIUM',
        title: 'Column Type Mismatch',
        desc: `String literal assigned to boolean column '${colMeta.name}' (${colMeta.rawType}).`,
        line,
        column
      });
    }
  }

  inferExprType(expr, scopeSources, outerScopes) {
    if (!expr) return 'OTHER';
    if (expr.type === 'LITERAL') return expr.dataType;
    if (expr.type === 'CAST_EXPR') return this.categorizeSqlType(expr.targetType);
    if (expr.type === 'FUNCTION_CALL') {
      if (['COUNT', 'SUM', 'AVG', 'LENGTH', 'CHAR_LENGTH', 'ABS', 'ROUND', 'CEIL', 'FLOOR', 'ROW_NUMBER', 'RANK'].includes(expr.upperName)) {
        return 'NUMBER';
      }
      if (['LOWER', 'UPPER', 'TRIM', 'SUBSTR', 'SUBSTRING', 'REPLACE', 'CONCAT', 'GROUP_CONCAT', 'STRING_AGG'].includes(expr.upperName)) {
        return 'STRING';
      }
      return 'OTHER';
    }
    if (expr.type === 'COLUMN_REF') {
      const colLower = (expr.column || '').toLowerCase();
      if (expr.table) {
        const src = scopeSources.get(expr.table.toLowerCase());
        if (src && src.columns.has(colLower)) return src.columns.get(colLower).category;
      } else {
        for (const src of scopeSources.values()) {
          if (src.columns.has(colLower)) return src.columns.get(colLower).category;
        }
      }
    }
    return 'OTHER';
  }

  collectAggregates(expr, acc = []) {
    if (!expr) return acc;
    if (expr.type === 'FUNCTION_CALL') {
      if (AGGREGATE_FUNCTIONS.has(expr.upperName) && !expr.overWindow) {
        acc.push(expr);
      } else {
        (expr.args || []).forEach(a => this.collectAggregates(a, acc));
      }
    } else if (expr.type === 'BINARY_EXPR') {
      this.collectAggregates(expr.left, acc);
      this.collectAggregates(expr.right, acc);
    } else if (expr.type === 'UNARY_EXPR' || expr.type === 'CAST_EXPR' || expr.type === 'IS_NULL_EXPR') {
      this.collectAggregates(expr.expr || expr.left, acc);
    } else if (expr.type === 'CASE_EXPR') {
      if (expr.operand) this.collectAggregates(expr.operand, acc);
      (expr.branches || []).forEach(b => {
        this.collectAggregates(b.whenExpr, acc);
        this.collectAggregates(b.thenExpr, acc);
      });
      if (expr.elseExpr) this.collectAggregates(expr.elseExpr, acc);
    }
    return acc;
  }

  collectNonAggregatedColumnRefs(expr, acc = []) {
    if (!expr) return acc;
    if (expr.type === 'COLUMN_REF') {
      acc.push(expr);
    } else if (expr.type === 'FUNCTION_CALL') {
      // Stop inside aggregate calls (they aggregate their inner columns)
      if (!AGGREGATE_FUNCTIONS.has(expr.upperName) || expr.overWindow) {
        (expr.args || []).forEach(a => this.collectNonAggregatedColumnRefs(a, acc));
      }
    } else if (expr.type === 'BINARY_EXPR') {
      this.collectNonAggregatedColumnRefs(expr.left, acc);
      this.collectNonAggregatedColumnRefs(expr.right, acc);
    } else if (expr.type === 'UNARY_EXPR' || expr.type === 'CAST_EXPR' || expr.type === 'IS_NULL_EXPR') {
      this.collectNonAggregatedColumnRefs(expr.expr || expr.left, acc);
    } else if (expr.type === 'BETWEEN_EXPR') {
      this.collectNonAggregatedColumnRefs(expr.left, acc);
      this.collectNonAggregatedColumnRefs(expr.low, acc);
      this.collectNonAggregatedColumnRefs(expr.high, acc);
    } else if (expr.type === 'LIKE_EXPR') {
      this.collectNonAggregatedColumnRefs(expr.left, acc);
      this.collectNonAggregatedColumnRefs(expr.right, acc);
    } else if (expr.type === 'CASE_EXPR') {
      if (expr.operand) this.collectNonAggregatedColumnRefs(expr.operand, acc);
      (expr.branches || []).forEach(b => {
        this.collectNonAggregatedColumnRefs(b.whenExpr, acc);
        this.collectNonAggregatedColumnRefs(b.thenExpr, acc);
      });
      if (expr.elseExpr) this.collectNonAggregatedColumnRefs(expr.elseExpr, acc);
    }
    // Note: Do NOT descend into SUBQUERY_EXPR / EXISTS_EXPR (they have their own scope)
    return acc;
  }

  collectColumnRefs(expr, acc = []) {
    if (!expr) return acc;
    if (expr.type === 'COLUMN_REF') acc.push(expr);
    else if (expr.type === 'BINARY_EXPR') {
      this.collectColumnRefs(expr.left, acc);
      this.collectColumnRefs(expr.right, acc);
    } else if (expr.type === 'UNARY_EXPR' || expr.type === 'CAST_EXPR' || expr.type === 'IS_NULL_EXPR') {
      this.collectColumnRefs(expr.expr || expr.left, acc);
    } else if (expr.type === 'FUNCTION_CALL') {
      (expr.args || []).forEach(a => this.collectColumnRefs(a, acc));
    }
    return acc;
  }

  collectExprKeys(expr) {
    const keys = [];
    if (!expr) return keys;
    if (expr.type === 'COLUMN_REF') {
      const col = expr.column.toLowerCase();
      if (expr.table) keys.push(`${expr.table.toLowerCase()}.${col}`);
      else keys.push(col);
    } else if (expr.type === 'FUNCTION_CALL') {
      // Grouping by expression like DATE(created_at)
      keys.push(expr.upperName);
    }
    return keys;
  }

  findClosestName(target, candidates) {
    if (!target || !candidates || candidates.length === 0) return null;
    const t = target.toLowerCase();
    let best = null;
    let bestDist = Infinity;

    for (const c of candidates) {
      const cl = c.toLowerCase();
      const d = this.levenshtein(t, cl);
      const maxAllowed = Math.max(1, Math.floor(t.length / 2));
      if (d <= maxAllowed && d < bestDist) {
        bestDist = d;
        best = c;
      }
    }
    return best;
  }

  levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[m][n];
  }
}
