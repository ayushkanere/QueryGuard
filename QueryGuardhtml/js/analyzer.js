/**
 * QueryGuard — Static Security, Syntax & Semantic Analysis Engine
 * Coordinates tokenizer, parser, semantic analyzer, taint engine, and rules.
 */

import { SqlLexer } from './tokenizer.js';
import { SqlParser } from './parser.js';
import { SqlSemanticAnalyzer } from './semantic-analyzer.js';
import { TaintEngine } from './taint-engine.js';
import { calculateScore, generateFixSuggestion } from './rules.js';

export class QueryGuardEngine {
  constructor() {
    this.sourcesList = [
      'input', 'raw_input', 'sys.argv', 'os.environ', 'os.getenv',
      'request.args', 'request.form', 'request.json', 'request.values',
      'request.GET', 'request.POST', 'flask.request', 'request.params',
      'request.cookies', 'request.headers',
      'args.get', 'form.get', 'json.get', 'values.get'
    ];
    this.sqlKeywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER', 'CREATE', 'TRUNCATE', 'MERGE', 'WITH', 'PRAGMA'];
    this.sqlClauses = ['FROM', 'WHERE', 'JOIN', 'INNER JOIN', 'LEFT JOIN', 'RIGHT JOIN', 'GROUP BY', 'HAVING', 'ORDER BY', 'UNION', 'VALUES', 'SET'];
    this.sinkMethods = ['execute', 'executemany', 'executescript', 'read_sql', 'read_sql_query', 'raw'];
    this.taintEngine = new TaintEngine(this.sourcesList);
  }

  /**
   * Main static analysis entry point
   * @param {string} code
   * @param {string} filename
   * @param {string} dialect
   * @param {object} options Optional { schema }
   * @returns {object} Analysis result
   */
  analyze(code, filename = 'main.py', dialect = 'generic', options = {}) {
    if (!code || !code.trim()) {
      return {
        filename,
        totalLines: 0,
        queriesDetected: 0,
        securityFindings: [],
        syntaxErrors: [],
        semanticFindings: [],
        informationalResults: [],
        findings: [],
        score: 100,
        securityScore: 100,
        validationComplete: false,
        validationNote: 'Partial validation (no code provided)',
        schemaAvailable: Boolean(options && options.schema),
        scoreBreakdown: 'No code provided.',
        taintMap: new Map()
      };
    }

    const lines = code.split(/\r?\n/);
    const isSqlFile = this.isPureSqlInput(code, filename);

    let syntaxErrors = [];
    let semanticFindings = [];
    let schemaAvailable = Boolean(options && options.schema);
    let hasDynamicUnparsedSql = false;

    if (isSqlFile) {
      const lexer = new SqlLexer(code);
      const tokens = lexer.tokenize();
      const parser = new SqlParser(tokens, code, dialect);
      const parseResult = parser.parse();
      syntaxErrors = parseResult.errors;

      const semantic = new SqlSemanticAnalyzer(code, dialect, options ? options.schema : null);
      const semResult = semantic.analyze(parseResult.statements);
      schemaAvailable = semResult.schemaAvailable;
      semanticFindings = [...parseResult.dialectFindings, ...semResult.findings];
    }

    // Layer 1 & 2: Statement Extraction & Preprocessing (handling multiline strings, continuations)
    const statements = this.extractStatements(lines);

    // Layer 3 & 5: Source Detection & Variable Assignments
    const { assignments, taintMap } = this.taintEngine.detectSourcesAndInitialTaint(statements);

    // Layer 6: Taint Propagation Engine (Transitive Closure)
    this.taintEngine.propagateTaint(assignments, taintMap);

    // Layer 4, 7 & 8: SQL Detection, SQL Construction & Sink Analysis
    const { sqlVars, sinks, plainSqlQueries } = this.analyzeSQLAndSinks(statements, taintMap, isSqlFile);

    // If analyzing Python file, extract and parse/validate static SQL strings
    if (!isSqlFile) {
      const extractedSqlUnits = [];

      plainSqlQueries.forEach(item => {
        extractedSqlUnits.push({
          sql: item.queryText,
          startLine: item.stmt.startLine
        });
      });

      sqlVars.forEach(sqlInfo => {
        if (sqlInfo.isPureLiteral && !sqlInfo.isFString && !sqlInfo.isConcat && !sqlInfo.isFormatCall && !sqlInfo.isPercent) {
          const cleanSql = this.unwrapPurePythonSqlLiteral(sqlInfo.expr);
          if (cleanSql && this.isSQLText(cleanSql)) {
            extractedSqlUnits.push({
              sql: cleanSql,
              startLine: sqlInfo.stmt.startLine
            });
          }
        } else {
          hasDynamicUnparsedSql = true;
        }
      });

      // Keep shared schema across statements inside the same Python file
      const sharedSchema = options && options.schema ? options.schema : new Map();
      const semanticRegistry = new SqlSemanticAnalyzer('', dialect, sharedSchema);

      extractedSqlUnits.forEach(unit => {
        const lexer = new SqlLexer(unit.sql);
        const tokens = lexer.tokenize();
        const parser = new SqlParser(tokens, unit.sql, dialect);
        const res = parser.parse();

        res.errors.forEach(err => {
          err.line = unit.startLine + (err.line - 1);
          if (err.dataFlow) {
            err.dataFlow.forEach(df => { df.line = err.line; });
          }
          syntaxErrors.push(err);
        });

        res.dialectFindings.forEach(df => {
          df.line = unit.startLine + (df.line - 1);
          semanticFindings.push(df);
        });

        // Register DDL across Python queries before validating statements
        res.statements.forEach(st => semanticRegistry.registerDDL(st));
        if (semanticRegistry.schemaTables.size > 0) schemaAvailable = true;

        const unitSemantic = new SqlSemanticAnalyzer(unit.sql, dialect, semanticRegistry.schemaTables);
        const semRes = unitSemantic.analyze(res.statements);
        if (semRes.schemaAvailable) schemaAvailable = true;

        semRes.findings.forEach(f => {
          f.line = unit.startLine + (f.line - 1);
          if (f.dataFlow) {
            f.dataFlow.forEach(step => { step.line = f.line; });
          }
          semanticFindings.push(f);
        });
      });
    }

    // Layer 9, 10 & 11: Security Rule Engine
    const allSecurityResults = this.evaluateRules(statements, sqlVars, sinks, taintMap, plainSqlQueries, isSqlFile);

    const securityFindings = allSecurityResults.filter(f => f.severity !== 'INFO');
    const informationalResults = allSecurityResults.filter(f => f.severity === 'INFO');

    const totalQueriesDetected = Math.max(
      isSqlFile ? 1 : 0,
      sqlVars.size + plainSqlQueries.length
    );

    const scoreInfo = calculateScore(securityFindings, syntaxErrors, semanticFindings, {
      schemaAvailable,
      hasDynamicUnparsedSql,
      queriesDetected: totalQueriesDetected
    });

    return {
      filename,
      totalLines: lines.length,
      queriesDetected: totalQueriesDetected,
      securityFindings,
      syntaxErrors,
      semanticFindings,
      informationalResults,
      findings: securityFindings,
      score: scoreInfo.score,
      securityScore: scoreInfo.securityScore,
      scoreBreakdown: scoreInfo.breakdown,
      validationComplete: scoreInfo.validationComplete,
      validationNote: scoreInfo.validationNote,
      schemaAvailable,
      taintMap
    };
  }

  /**
   * Unwrap Python string literals (including triple quotes and parenthesized multi-line string literals)
   * @param {string} expr
   * @returns {string}
   */
  unwrapPurePythonSqlLiteral(expr) {
    if (!expr) return '';
    let trimmed = expr.trim();
    const isParenthesized = trimmed.startsWith('(') && trimmed.endsWith(')');
    const target = isParenthesized ? trimmed.slice(1, -1) : trimmed;
    const parts = [];
    const partRegex = /"""([\s\S]*?)"""|'''([\s\S]*?)'''|"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'/g;
    let m;
    while ((m = partRegex.exec(target)) !== null) {
      parts.push(m[1] ?? m[2] ?? m[3] ?? m[4] ?? '');
    }
    if (parts.length > 0) {
      return parts.join('\n').trim();
    }
    return trimmed.replace(/^[fFrRuU]?["']{1,3}|["']{1,3}$/g, '').trim();
  }

  /**
   * Extract logical statements preserving original physical line ranges
   * @param {string[]} lines
   * @returns {Array<{text: string, startLine: number, endLine: number, rawLines: string[]}>}
   */
  extractStatements(lines) {
    const statements = [];
    let i = 0;

    while (i < lines.length) {
      let currentLine = lines[i];
      let startLine = i + 1;
      let endLine = i + 1;
      let statementText = currentLine;

      // Track total triple-quote occurrences so lines like `'""" + var + """'` stay balanced
      let tripleQuoteMatch = currentLine.match(/"""|'''/g);
      if (tripleQuoteMatch && tripleQuoteMatch.length % 2 !== 0) {
        let quoteType = tripleQuoteMatch[0];
        let totalCount = (currentLine.match(new RegExp(quoteType, 'g')) || []).length;
        i++;
        while (i < lines.length) {
          statementText += '\n' + lines[i];
          endLine = i + 1;
          totalCount += (lines[i].match(new RegExp(quoteType, 'g')) || []).length;
          if (totalCount % 2 === 0) {
            break;
          }
          i++;
        }
      }
      // Handle parenthesized multiline statements e.g. query = ("..."\n "...")
      else if (this.hasUnbalancedParen(currentLine) || currentLine.trim().endsWith('\\')) {
        let openParenCount = (currentLine.match(/\(/g) || []).length - (currentLine.match(/\)/g) || []).length;
        let isContinuation = currentLine.trim().endsWith('\\');

        i++;
        while (i < lines.length && (openParenCount > 0 || isContinuation)) {
          statementText += '\n' + lines[i];
          endLine = i + 1;

          openParenCount += (lines[i].match(/\(/g) || []).length - (lines[i].match(/\)/g) || []).length;
          isContinuation = lines[i].trim().endsWith('\\');

          if (openParenCount <= 0 && !isContinuation) {
            break;
          }
          i++;
        }
      }

      statements.push({
        text: statementText,
        startLine,
        endLine,
        rawLines: lines.slice(startLine - 1, endLine)
      });
      i++;
    }

    return statements;
  }

  hasUnbalancedParen(line) {
    const opens = (line.match(/\(/g) || []).length;
    const closes = (line.match(/\)/g) || []).length;
    return opens > closes;
  }

  /**
   * Check if '+' concatenation only joins pure string literals with no variables/calls
   */
  isConstantOnlyConcat(expr) {
    if (!expr.includes('+')) return false;
    const strippedStrings = expr
      .replace(/"""[\s\S]*?"""|'''[\s\S]*?'''|"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'/g, '')
      .replace(/[\s+()]/g, '');
    return strippedStrings.length === 0;
  }

  /**
   * Analyze a SQL-bearing expression for formatting method & interpolated tainted variables
   */
  inspectSqlExpr(varName, expr, stmt, taintMap) {
    const isFString = /^[fF]["']/.test(expr) || /\bf"""|\bf'''|\bf"|\bf'/i.test(expr);
    const hasPlus = expr.includes('+');
    const isConstantConcat = hasPlus && this.isConstantOnlyConcat(expr);
    const isConcat = hasPlus && !isConstantConcat;
    const isFormatCall = /\.format\s*\(/.test(expr);
    const isPercent = /%[sdr]/.test(expr) && /["'][\s\S]*%/.test(expr) && !/,\s*[\[(]/.test(expr);

    // Percent modulo in Python SQL: check for `% var` outside quotes vs placeholder `%s`
    const hasPythonPercentOperator = /["']\s*%\s*[A-Za-z_(]/.test(expr);
    const actualPercentFormat = isPercent && hasPythonPercentOperator;

    const hasParamsArgPlaceholder = (expr.includes('%s') || expr.includes('?') || /%\([a-zA-Z0-9_]+\)s/.test(expr)) &&
      !isFString && !isConcat && !isFormatCall && !actualPercentFormat;
    const isPureLiteral = !isFString && !isConcat && !isFormatCall && !actualPercentFormat;

    let interpolatedTaintedVar = null;
    for (const [taintedVar, taintInfo] of taintMap.entries()) {
      const varRegex = new RegExp(`\\b${taintedVar}\\b`);
      if (varRegex.test(expr)) {
        interpolatedTaintedVar = { name: taintedVar, info: taintInfo };
        break;
      }
    }

    return {
      varName,
      expr,
      stmt,
      isFString,
      isConcat,
      isFormatCall,
      isPercent: actualPercentFormat,
      hasParamsArgPlaceholder,
      isPureLiteral,
      interpolatedTaintedVar
    };
  }

  /**
   * Layer 4, 7 & 8: SQL Detection, SQL Construction & Database Sink Analysis
   */
  analyzeSQLAndSinks(statements, taintMap, isSqlFile = false) {
    const sqlVars = new Map();
    const sinks = [];
    const plainSqlQueries = [];

    const sinkPattern = new RegExp(`\\b([A-Za-z_][A-Za-z0-9_.]*)\\.(${this.sinkMethods.join('|')})\\s*\\(\\s*([\\s\\S]+?)\\s*\\)`);

    statements.forEach(stmt => {
      const text = stmt.text;
      const trimmed = text.trim();

      // Skip Python single-line comments or empty lines
      if (!trimmed || (!isSqlFile && trimmed.startsWith('#'))) return;

      const sinkMatch = text.match(sinkPattern);
      const assignMatch = text.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(\+?=)\s*([\s\S]+)$/);

      if (!isSqlFile && this.isSQLText(text) && !assignMatch && !sinkMatch) {
        // Ignore Python docstrings/comments that happen to contain SQL words unless SQL-like
        if (!trimmed.startsWith('#')) {
          plainSqlQueries.push({
            stmt,
            queryText: text
          });
        }
      }

      if (assignMatch) {
        const varName = assignMatch[1];
        const op = assignMatch[2];
        const expr = assignMatch[3].trim();

        const prevSqlInfo = sqlVars.get(varName);
        if (this.isSQLText(expr) || (op === '+=' && prevSqlInfo)) {
          const info = this.inspectSqlExpr(varName, expr, stmt, taintMap);
          if (op === '+=' && prevSqlInfo) {
            info.isFString = prevSqlInfo.isFString || info.isFString;
            info.isConcat = prevSqlInfo.isConcat || info.isConcat || expr.includes('+') || !info.isPureLiteral;
            info.isFormatCall = prevSqlInfo.isFormatCall || info.isFormatCall;
            info.isPercent = prevSqlInfo.isPercent || info.isPercent;
            info.isPureLiteral = prevSqlInfo.isPureLiteral && info.isPureLiteral && !info.isConcat;
            info.interpolatedTaintedVar = prevSqlInfo.interpolatedTaintedVar || info.interpolatedTaintedVar;
            info.expr = `${prevSqlInfo.expr}\n+= ${expr}`;
          }
          sqlVars.set(varName, info);
        }
      }

      if (sinkMatch) {
        const dbObj = sinkMatch[1];
        const method = sinkMatch[2];
        const argsText = sinkMatch[3].trim();

        const args = this.splitArgs(argsText);
        const targetSqlVar = args[0] ? args[0].trim() : '';
        const paramsArg = args.length > 1 ? args[1].trim() : null;

        if (!sqlVars.has(targetSqlVar) && this.isSQLText(targetSqlVar)) {
          const inlineInfo = this.inspectSqlExpr(targetSqlVar, targetSqlVar, stmt, taintMap);
          sqlVars.set(targetSqlVar, inlineInfo);
        }

        sinks.push({
          stmt,
          dbObj,
          method,
          targetSqlVar,
          paramsArg,
          fullCallText: sinkMatch[0]
        });
      }
    });

    return { sqlVars, sinks, plainSqlQueries };
  }

  /**
   * Layer 9, 10 & 11: Security Rule Engine & Finding Evaluator
   */
  evaluateRules(statements, sqlVars, sinks, taintMap, plainSqlQueries, isSqlFile = false) {
    const results = [];
    const processedSqlVars = new Set();

    sinks.forEach(sink => {
      const sqlVarName = sink.targetSqlVar;
      const sqlInfo = sqlVars.get(sqlVarName);
      const isTaintedVarDirect = taintMap.get(sqlVarName);
      if (sqlVarName) processedSqlVars.add(sqlVarName);

      // Safe Parameterized Query (driver-bound second argument + non-dynamic query template)
      if (sink.paramsArg && (sqlInfo ? (sqlInfo.hasParamsArgPlaceholder || sqlInfo.isPureLiteral) : false)) {
        results.push({
          rule: 'QG-SQL-005',
          category: 'INFO',
          severity: 'INFO',
          status: 'SAFE',
          confidence: 'HIGH',
          title: 'Safe Parameterized Query',
          desc: 'A parameterized SQL query was detected with safe driver placeholder binding. Untrusted input is safely bound separately by the database driver.',
          securityImpact: 'None',
          scoreDeduction: 0,
          line: sink.stmt.startLine,
          snippet: sink.stmt.text,
          fix: null,
          dataFlow: [
            { type: 'safe', label: 'Parameterized Execution', detail: sink.fullCallText, line: sink.stmt.startLine }
          ]
        });
        return;
      }

      // Confirmed tainted input flowing through dynamic SQL into sink
      if (sqlInfo && sqlInfo.interpolatedTaintedVar) {
        const { name: tVar, info: tInfo } = sqlInfo.interpolatedTaintedVar;
        const fmtType = sqlInfo.isFString
          ? 'f-string interpolation'
          : sqlInfo.isConcat
            ? 'string concatenation'
            : sqlInfo.isFormatCall
              ? '.format() call'
              : '% string formatting';

        const dataFlow = [
          ...tInfo.trace,
          {
            type: 'construction',
            label: 'Unsafe Dynamic SQL Construction',
            detail: `${sqlVarName} = ${this.truncateSnippet(sqlInfo.expr, 45)}`,
            line: sqlInfo.stmt.startLine
          },
          {
            type: 'sink',
            label: 'Database Execution Sink',
            detail: sink.fullCallText,
            line: sink.stmt.startLine
          }
        ];

        results.push({
          rule: 'QG-SQL-001',
          category: 'SECURITY',
          severity: 'CRITICAL',
          status: 'VULNERABLE',
          confidence: 'HIGH',
          title: 'Confirmed SQL Injection Vulnerability',
          desc: `Untrusted user input ('${tVar}') flows directly into an unsafe dynamic SQL string via ${fmtType}, which is executed at ${sink.fullCallText}.`,
          securityImpact: 'Critical (SQL Injection Risk)',
          scoreDeduction: 35,
          line: sink.stmt.startLine,
          snippet: sqlInfo.stmt.startLine === sink.stmt.startLine ? sink.stmt.text : `${sqlInfo.stmt.text}\n${sink.stmt.text}`,
          fix: generateFixSuggestion(sqlInfo, tVar),
          dataFlow
        });
        return;
      }

      // Direct tainted variable passed to sink
      if (isTaintedVarDirect) {
        results.push({
          rule: 'QG-SQL-001',
          category: 'SECURITY',
          severity: 'CRITICAL',
          status: 'VULNERABLE',
          confidence: 'HIGH',
          title: 'Confirmed SQL Injection Risk',
          desc: `Tainted variable '${sqlVarName}' is passed directly to database execution sink '${sink.method}' without parameterization.`,
          securityImpact: 'Critical (SQL Injection Risk)',
          scoreDeduction: 35,
          line: sink.stmt.startLine,
          snippet: sink.stmt.text,
          fix: `cursor.execute("SELECT ... WHERE col = %s", (${sqlVarName},))`,
          dataFlow: [
            ...isTaintedVarDirect.trace,
            { type: 'sink', label: 'Database Execution Sink', detail: sink.fullCallText, line: sink.stmt.startLine }
          ]
        });
        return;
      }

      // Unsafe string formatting directly in sink or executescript() with dynamic SQL
      if (sqlInfo && !sqlInfo.isPureLiteral) {
        const isExplicitFormatting = sqlInfo.isFString || sqlInfo.isFormatCall || sqlInfo.isPercent || sink.method === 'executescript';
        if (isExplicitFormatting) {
          results.push({
            rule: 'QG-SQL-004',
            category: 'SECURITY',
            severity: 'HIGH',
            status: 'VULNERABLE',
            confidence: 'MEDIUM',
            title: 'Unsafe Dynamic String Formatting in SQL Sink',
            desc: `SQL passed to '${sink.fullCallText}' uses unsafe ${sqlInfo.isFString ? 'f-string interpolation' : sqlInfo.isFormatCall ? '.format()' : sqlInfo.isPercent ? '% formatting' : 'executescript'} instead of parameterized binding.`,
            securityImpact: 'High (Potential SQL Injection)',
            scoreDeduction: 20,
            line: sink.stmt.startLine,
            snippet: sqlInfo.stmt.startLine === sink.stmt.startLine ? sink.stmt.text : `${sqlInfo.stmt.text}\n${sink.stmt.text}`,
            fix: generateFixSuggestion(sqlInfo, 'param_value'),
            dataFlow: [
              { type: 'construction', label: 'Dynamic SQL Formatting', detail: this.truncateSnippet(sqlInfo.expr, 45), line: sqlInfo.stmt.startLine },
              { type: 'sink', label: 'Database Execution Sink', detail: sink.fullCallText, line: sink.stmt.startLine }
            ]
          });
          return;
        }

        results.push({
          rule: 'QG-SQL-003',
          category: 'SECURITY',
          severity: 'MEDIUM',
          status: 'WARNING',
          confidence: 'LOW',
          title: 'Dynamic SQL Construction with Unknown Origin',
          desc: `Query '${sqlVarName}' is constructed dynamically using string concatenation, but untrusted input origin could not be confirmed in this scope.`,
          securityImpact: 'Medium (Dynamic SQL Construction)',
          scoreDeduction: 10,
          line: sqlInfo.stmt.startLine,
          snippet: sqlInfo.stmt.text,
          fix: generateFixSuggestion(sqlInfo, 'value'),
          dataFlow: [
            { type: 'construction', label: 'Dynamic SQL String', detail: sqlInfo.expr, line: sqlInfo.stmt.startLine },
            { type: 'sink', label: 'Database Execution Sink', detail: sink.fullCallText, line: sink.stmt.startLine }
          ]
        });
        return;
      }

      // Safe Constant SQL query executed at sink
      if (sqlInfo && sqlInfo.isPureLiteral) {
        results.push({
          rule: 'QG-SQL-006',
          category: 'INFO',
          severity: 'INFO',
          status: 'SAFE',
          confidence: 'HIGH',
          title: 'Constant SQL Query',
          desc: 'A constant SQL query was detected and no untrusted input was identified in the SQL construction or execution flow.',
          securityImpact: 'None',
          scoreDeduction: 0,
          line: sink.stmt.startLine,
          snippet: sink.stmt.text,
          fix: null,
          dataFlow: [
            { type: 'safe', label: 'Constant Query Execution', detail: sink.fullCallText, line: sink.stmt.startLine }
          ]
        });
        return;
      }

      // Parameterized execution where SQL variable wasn't assigned in local snippet
      if (sink.paramsArg) {
        results.push({
          rule: 'QG-SQL-005',
          category: 'INFO',
          severity: 'INFO',
          status: 'SAFE',
          confidence: 'MEDIUM',
          title: 'Safe Parameterized Query',
          desc: 'Database execution uses parameterized argument binding.',
          securityImpact: 'None',
          scoreDeduction: 0,
          line: sink.stmt.startLine,
          snippet: sink.stmt.text,
          fix: null,
          dataFlow: [
            { type: 'safe', label: 'Parameterized Execution', detail: sink.fullCallText, line: sink.stmt.startLine }
          ]
        });
        return;
      }

      // Suspicious execution of an opaque/unknown variable without parameterization
      if (sqlVarName) {
        results.push({
          rule: 'QG-SQL-003',
          category: 'SECURITY',
          severity: 'LOW',
          status: 'WARNING',
          confidence: 'LOW',
          title: 'Unverified SQL Execution Variable',
          desc: `Variable '${sqlVarName}' is passed to '${sink.fullCallText}' without parameterization, and its SQL definition could not be statically verified in scope.`,
          securityImpact: 'Low (Unverified SQL Execution Pattern)',
          scoreDeduction: 5,
          line: sink.stmt.startLine,
          snippet: sink.stmt.text,
          fix: `Ensure '${sqlVarName}' is a static query and bind parameters via cursor.execute(query, (param,)).`,
          dataFlow: [
            { type: 'sink', label: 'Unverified Execution Sink', detail: sink.fullCallText, line: sink.stmt.startLine }
          ]
        });
      }
    });

    // Unexecuted SQL variables
    for (const [vName, sqlInfo] of sqlVars.entries()) {
      if (processedSqlVars.has(vName)) continue;

      if (sqlInfo.interpolatedTaintedVar) {
        const { name: tVar, info: tInfo } = sqlInfo.interpolatedTaintedVar;
        results.push({
          rule: 'QG-SQL-002',
          category: 'SECURITY',
          severity: 'HIGH',
          status: 'VULNERABLE',
          confidence: 'HIGH',
          title: 'Tainted Variable Interpolated in SQL Construction',
          desc: `Untrusted user input ('${tVar}') flows into dynamic SQL string construction for variable '${vName}'.`,
          securityImpact: 'High (SQL Injection Risk)',
          scoreDeduction: 20,
          line: sqlInfo.stmt.startLine,
          snippet: sqlInfo.stmt.text,
          fix: generateFixSuggestion(sqlInfo, tVar),
          dataFlow: [
            ...tInfo.trace,
            { type: 'construction', label: 'Dynamic SQL String', detail: `${vName} = ${this.truncateSnippet(sqlInfo.expr, 45)}`, line: sqlInfo.stmt.startLine }
          ]
        });
      } else if (!sqlInfo.isPureLiteral) {
        results.push({
          rule: 'QG-SQL-003',
          category: 'SECURITY',
          severity: 'MEDIUM',
          status: 'WARNING',
          confidence: 'LOW',
          title: 'Dynamic SQL Construction with Unknown Origin',
          desc: `Query variable '${vName}' is constructed dynamically using string concatenation or formatting.`,
          securityImpact: 'Medium (Dynamic SQL Construction)',
          scoreDeduction: 10,
          line: sqlInfo.stmt.startLine,
          snippet: sqlInfo.stmt.text,
          fix: generateFixSuggestion(sqlInfo, 'value'),
          dataFlow: [
            { type: 'construction', label: 'Dynamic SQL String', detail: sqlInfo.expr, line: sqlInfo.stmt.startLine }
          ]
        });
      } else {
        results.push({
          rule: 'QG-SQL-006',
          category: 'INFO',
          severity: 'INFO',
          status: 'SAFE',
          confidence: 'HIGH',
          title: 'Constant SQL Query',
          desc: 'A constant SQL query was detected and no untrusted input was identified in the SQL construction or execution flow.',
          securityImpact: 'None',
          scoreDeduction: 0,
          line: sqlInfo.stmt.startLine,
          snippet: sqlInfo.stmt.text,
          fix: null,
          dataFlow: [
            { type: 'safe', label: 'Constant SQL Variable', detail: sqlInfo.expr, line: sqlInfo.stmt.startLine }
          ]
        });
      }
    }

    if (isSqlFile || plainSqlQueries.length > 0) {
      if (isSqlFile && plainSqlQueries.length === 0 && sqlVars.size === 0) {
        results.push({
          rule: 'QG-SQL-007',
          category: 'INFO',
          severity: 'INFO',
          status: 'SAFE',
          confidence: 'HIGH',
          title: 'Plain SQL Query Structure',
          desc: 'Plain SQL script analyzed; no dynamic Python string interpolation or execution sink was present.',
          securityImpact: 'None',
          scoreDeduction: 0,
          line: 1,
          snippet: statements[0] ? statements[0].text : '',
          fix: null,
          dataFlow: [
            { type: 'safe', label: 'Plain SQL Script', detail: 'No untrusted Python input flow', line: 1 }
          ]
        });
      } else {
        plainSqlQueries.forEach(item => {
          results.push({
            rule: 'QG-SQL-007',
            category: 'INFO',
            severity: 'INFO',
            status: 'SAFE',
            confidence: 'HIGH',
            title: 'Plain SQL Query Structure',
            desc: 'Plain SQL syntax identified, with no untrusted user-input data flow or executable Python code.',
            securityImpact: 'None',
            scoreDeduction: 0,
            line: item.stmt.startLine,
            snippet: item.stmt.text,
            fix: null,
            dataFlow: [
              { type: 'safe', label: 'Plain SQL Query', detail: 'No user input flow detected', line: item.stmt.startLine }
            ]
          });
        });
      }
    }

    return results;
  }

  /**
   * Determine whether input should be analyzed directly as SQL rather than Python host code.
   * Strips SQL comments and single-quoted literals before checking for Python syntax so SQL clauses
   * like `WHERE status = 'active'` or `'import'` inside strings never misclassify SQL as Python.
   * @param {string} code
   * @param {string} filename
   * @returns {boolean}
   */
  isPureSqlInput(code, filename = '') {
    if (filename && filename.toLowerCase().endsWith('.sql')) return true;
    if (!code || !code.trim()) return false;

    const sanitized = code
      .replace(/\/\*[\s\S]*?\*\//g, ' ')
      .replace(/--[^\n]*/g, ' ')
      .replace(/'([^'\\]|\\.)*'/g, "''");

    const hasPythonDefOrClass = /^\s*(?:async\s+)?(?:def|class)\s+[A-Za-z_][A-Za-z0-9_]*\s*[:(]/m.test(sanitized);
    const hasPythonImport = /^\s*(?:import\s+[A-Za-z_]|from\s+[A-Za-z_.][\w.]*\s+import\s+)/m.test(sanitized);
    const hasPythonComment = /^\s*#/m.test(sanitized);
    const hasPythonSink = new RegExp(`\\b[A-Za-z_][A-Za-z0-9_.]*\\.(?:${this.sinkMethods.join('|')})\\s*\\(`).test(sanitized);

    if (hasPythonDefOrClass || hasPythonImport || hasPythonComment || hasPythonSink) {
      return false;
    }

    const trimmed = sanitized.trim();
    const startsWithSqlStatement = /^(?:\(?\s*(?:WITH|SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|TRUNCATE|MERGE|PRAGMA|WHERE|FROM|HAVING|GROUP\s+BY|ORDER\s+BY|JOIN|INNER\s+JOIN|LEFT\s+JOIN|RIGHT\s+JOIN|FULL\s+JOIN|CROSS\s+JOIN)\b)/i.test(trimmed) &&
      !/^(?:WITH|SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|TRUNCATE|MERGE|PRAGMA|WHERE|FROM|HAVING|GROUP|ORDER|JOIN)\s*\+?=/i.test(trimmed);

    if (startsWithSqlStatement) {
      return true;
    }

    const hasPythonAssignment = /^\s*[A-Za-z_][A-Za-z0-9_]*\s*\+?=\s*(?:[fFrRuU]?["']|\(|[A-Za-z_][A-Za-z0-9_.]*\s*[\[(])/m.test(sanitized);
    if (hasPythonAssignment) {
      return false;
    }

    return this.isSQLText(trimmed);
  }

  isSQLText(text) {
    if (!text) return false;
    const hasKeyword = this.sqlKeywords.some(kw => new RegExp(`\\b${kw}\\b`, 'i').test(text));
    const hasClause = this.sqlClauses.some(cl => new RegExp(`\\b${cl}\\b`, 'i').test(text));
    return hasKeyword || (hasClause && text.length > 15);
  }

  truncateSnippet(str, maxLen = 50) {
    if (!str) return '';
    const clean = str.replace(/\s+/g, ' ').trim();
    return clean.length > maxLen ? clean.substring(0, maxLen) + '...' : clean;
  }

  splitArgs(text) {
    const result = [];
    let cur = '';
    let depth = 0;
    let quote = null;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (quote) {
        cur += c;
        if (c === '\\') {
          cur += text[i + 1] || '';
          i++;
        } else if (c === quote) {
          quote = null;
        }
        continue;
      }
      if (c === '"' || c === "'") {
        quote = c;
        cur += c;
        continue;
      }
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') depth--;
      if (c === ',' && depth === 0) {
        result.push(cur);
        cur = '';
      } else {
        cur += c;
      }
    }
    if (cur.trim()) result.push(cur);
    return result;
  }
}
