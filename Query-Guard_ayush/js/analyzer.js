/**
 * QueryGuard — Static Security & Syntax Analysis Engine
 * Coordinates tokenizer, parser, taint engine, and rules to analyze code for SQL injection risks.
 */

import { SqlLexer } from './tokenizer.js';
import { SqlParser } from './parser.js';
import { TaintEngine } from './taint-engine.js';
import { calculateScore, generateFixSuggestion } from './rules.js';

export class QueryGuardEngine {
  constructor() {
    this.sourcesList = [
      'input', 'raw_input', 'sys.argv', 'os.environ', 'os.getenv',
      'request.args', 'request.form', 'request.json', 'request.values',
      'request.GET', 'request.POST', 'flask.request', 'request.params',
      'args.get', 'form.get', 'json.get', 'values.get'
    ];
    this.sqlKeywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'ALTER', 'CREATE', 'TRUNCATE', 'MERGE'];
    this.sqlClauses = ['FROM', 'WHERE', 'JOIN', 'INNER JOIN', 'LEFT JOIN', 'RIGHT JOIN', 'GROUP BY', 'HAVING', 'ORDER BY', 'UNION', 'VALUES', 'SET'];
    this.sinkMethods = ['execute', 'executemany', 'read_sql', 'read_sql_query', 'raw'];
    this.taintEngine = new TaintEngine(this.sourcesList);
  }

  /**
   * Main static analysis entry point
   * @param {string} code
   * @param {string} filename
   * @param {string} dialect
   * @returns {object} Analysis result
   */
  analyze(code, filename = 'main.py', dialect = 'generic') {
    if (!code || !code.trim()) {
      return {
        filename,
        totalLines: 0,
        queriesDetected: 0,
        securityFindings: [],
        syntaxErrors: [],
        informationalResults: [],
        findings: [],
        score: 100,
        scoreBreakdown: 'No code provided.'
      };
    }

    const lines = code.split('\n');
    const isSqlFile = filename.endsWith('.sql') || (!code.includes('def ') && !code.includes('import ') && !code.includes('cursor.') && this.isSQLText(code));

    let syntaxErrors = [];

    if (isSqlFile) {
      const lexer = new SqlLexer(code);
      const tokens = lexer.tokenize();
      const parser = new SqlParser(tokens, code, dialect);
      const parseResult = parser.parse();
      syntaxErrors = parseResult.errors;
    }

    // Layer 1 & 2: Statement Extraction & Preprocessing (handling multiline strings, continuations)
    const statements = this.extractStatements(lines);

    // Layer 3 & 5: Source Detection & Variable Assignments
    const { assignments, taintMap } = this.taintEngine.detectSourcesAndInitialTaint(statements);

    // Layer 6: Taint Propagation Engine (Transitive Closure)
    this.taintEngine.propagateTaint(assignments, taintMap);

    // Layer 4, 7 & 8: SQL Detection, SQL Construction & Sink Analysis
    const { sqlVars, sinks, plainSqlQueries } = this.analyzeSQLAndSinks(statements, taintMap);

    // If analyzing Python file, run SQL syntax parser on extracted SQL strings
    if (!isSqlFile) {
      plainSqlQueries.forEach(item => {
        const lexer = new SqlLexer(item.queryText);
        const tokens = lexer.tokenize();
        const parser = new SqlParser(tokens, item.queryText, dialect);
        const res = parser.parse();
        res.errors.forEach(err => {
          err.line = item.stmt.startLine + (err.line - 1);
          syntaxErrors.push(err);
        });
      });

      sqlVars.forEach(sqlInfo => {
        if (sqlInfo.isPureLiteral && !sqlInfo.isFString && !sqlInfo.isConcat && !sqlInfo.isFormatCall) {
          let cleanSql = sqlInfo.expr.replace(/^[fF]?["']{1,3}|["']{1,3}$/g, '').trim();
          if (this.isSQLText(cleanSql)) {
            const lexer = new SqlLexer(cleanSql);
            const tokens = lexer.tokenize();
            const parser = new SqlParser(tokens, cleanSql, dialect);
            const res = parser.parse();
            res.errors.forEach(err => {
              err.line = sqlInfo.stmt.startLine + (err.line - 1);
              syntaxErrors.push(err);
            });
          }
        }
      });
    }

    // Layer 9, 10 & 11: Rule Engine, Severity Calculation & Report Generation
    const allResults = this.evaluateRules(statements, sqlVars, sinks, taintMap, plainSqlQueries);

    // Separate Security Findings (CRITICAL, HIGH, MEDIUM, LOW) from Informational Results (INFO)
    const securityFindings = allResults.filter(f => f.severity !== 'INFO');
    const informationalResults = allResults.filter(f => f.severity === 'INFO');

    const scoreInfo = calculateScore(securityFindings);

    const totalQueriesDetected = Math.max(
      isSqlFile ? 1 : 0,
      sqlVars.size + plainSqlQueries.length
    );

    return {
      filename,
      totalLines: lines.length,
      queriesDetected: totalQueriesDetected,
      securityFindings,
      syntaxErrors,
      informationalResults,
      findings: securityFindings,
      score: scoreInfo.score,
      scoreBreakdown: scoreInfo.breakdown,
      taintMap
    };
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

      // Handle multiline strings (""" or ''')
      let tripleQuoteMatch = currentLine.match(/"""|'''/g);
      if (tripleQuoteMatch && tripleQuoteMatch.length % 2 !== 0) {
        let quoteType = tripleQuoteMatch[0];
        i++;
        while (i < lines.length) {
          statementText += '\n' + lines[i];
          endLine = i + 1;
          if (lines[i].includes(quoteType)) {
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
   * Layer 4, 7 & 8: SQL Detection, SQL Construction & Database Sink Analysis
   */
  analyzeSQLAndSinks(statements, taintMap) {
    const sqlVars = new Map();
    const sinks = [];
    const plainSqlQueries = [];

    statements.forEach(stmt => {
      const text = stmt.text;

      if (this.isSQLText(text) && !text.includes('=') && !text.includes('execute')) {
        plainSqlQueries.push({
          stmt,
          queryText: text
        });
      }

      const assignMatch = text.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$/);
      if (assignMatch) {
        const varName = assignMatch[1];
        const expr = assignMatch[2].trim();

        if (this.isSQLText(expr)) {
          const isFString = /^[fF]["']/.test(expr) || /f"""|f'''/i.test(expr);
          const isConcat = expr.includes('+');
          const isFormatCall = /\.format\s*\(/.test(expr);
          const isPercent = /%[sdr]/.test(expr) && expr.includes('%');

          const hasParamsArgPlaceholder = (expr.includes('%s') || expr.includes('?')) && !isFString && !isConcat && !isFormatCall;
          const isPureLiteral = !isFString && !isConcat && !isFormatCall && !isPercent;

          let interpolatedTaintedVar = null;
          for (const [taintedVar, taintInfo] of taintMap.entries()) {
            const varRegex = new RegExp(`\\b${taintedVar}\\b`);
            if (varRegex.test(expr)) {
              interpolatedTaintedVar = { name: taintedVar, info: taintInfo };
              break;
            }
          }

          sqlVars.set(varName, {
            varName,
            expr,
            stmt,
            isFString,
            isConcat,
            isFormatCall,
            isPercent,
            hasParamsArgPlaceholder,
            isPureLiteral,
            interpolatedTaintedVar
          });
        }
      }

      const sinkMatch = text.match(/\b([A-Za-z_][A-Za-z0-9_]*)\.execute\w*\s*\(\s*([\s\S]+?)\s*\)/);
      if (sinkMatch) {
        const dbObj = sinkMatch[1];
        const argsText = sinkMatch[2].trim();

        const args = this.splitArgs(argsText);
        const targetSqlVar = args[0] ? args[0].trim() : '';
        const paramsArg = args.length > 1 ? args[1].trim() : null;

        if (!sqlVars.has(targetSqlVar) && this.isSQLText(targetSqlVar)) {
          const expr = targetSqlVar;
          const isFString = /^[fF]["']/.test(expr) || /f"""|f'''/i.test(expr);
          const isConcat = expr.includes('+');
          const isFormatCall = /\.format\s*\(/.test(expr);
          const isPercent = /%[sdr]/.test(expr) && expr.includes('%');
          const hasParamsArgPlaceholder = (expr.includes('%s') || expr.includes('?')) && !isFString && !isConcat && !isFormatCall;
          const isPureLiteral = !isFString && !isConcat && !isFormatCall && !isPercent;

          let interpolatedTaintedVar = null;
          for (const [taintedVar, taintInfo] of taintMap.entries()) {
            const varRegex = new RegExp(`\\b${taintedVar}\\b`);
            if (varRegex.test(expr)) {
              interpolatedTaintedVar = { name: taintedVar, info: taintInfo };
              break;
            }
          }

          sqlVars.set(targetSqlVar, {
            varName: targetSqlVar,
            expr,
            stmt,
            isFString,
            isConcat,
            isFormatCall,
            isPercent,
            hasParamsArgPlaceholder,
            isPureLiteral,
            interpolatedTaintedVar
          });
        }

        sinks.push({
          stmt,
          dbObj,
          targetSqlVar,
          paramsArg,
          fullCallText: sinkMatch[0]
        });
      }
    });

    return { sqlVars, sinks, plainSqlQueries };
  }

  /**
   * Layer 9, 10 & 11: Rule Engine & Finding Evaluator
   */
  evaluateRules(statements, sqlVars, sinks, taintMap, plainSqlQueries) {
    const results = [];
    const processedSqlVars = new Set();

    sinks.forEach(sink => {
      const sqlVarName = sink.targetSqlVar;
      const sqlInfo = sqlVars.get(sqlVarName);
      const isTaintedVarDirect = taintMap.get(sqlVarName);
      if (sqlVarName) processedSqlVars.add(sqlVarName);

      if (sink.paramsArg && (sqlInfo ? (sqlInfo.hasParamsArgPlaceholder || sqlInfo.isPureLiteral) : true)) {
        results.push({
          rule: 'QG-SQL-005',
          severity: 'INFO',
          status: 'SAFE',
          confidence: 'HIGH',
          title: 'Safe Parameterized Query',
          desc: `A parameterized SQL query was detected with safe driver placeholder binding. Untrusted input is safely bound separately by the database driver.`,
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

      if (sqlInfo && sqlInfo.interpolatedTaintedVar) {
        const { name: tVar, info: tInfo } = sqlInfo.interpolatedTaintedVar;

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
          severity: 'CRITICAL',
          status: 'VULNERABLE',
          confidence: 'HIGH',
          title: 'Confirmed SQL Injection Vulnerability',
          desc: `Untrusted user input ('${tVar}') flows directly into an unsafe dynamic SQL string via ${sqlInfo.isFString ? 'f-string interpolation' : sqlInfo.isConcat ? 'string concatenation' : '.format()'}, which is executed at ${sink.fullCallText}.`,
          securityImpact: 'High (SQL Injection Risk)',
          scoreDeduction: 35,
          line: sink.stmt.startLine,
          snippet: sqlInfo.stmt.text + '\n' + sink.stmt.text,
          fix: generateFixSuggestion(sqlInfo, tVar),
          dataFlow
        });
        return;
      }

      if (isTaintedVarDirect) {
        results.push({
          rule: 'QG-SQL-001',
          severity: 'CRITICAL',
          status: 'VULNERABLE',
          confidence: 'HIGH',
          title: 'Confirmed SQL Injection Risk',
          desc: `Tainted variable '${sqlVarName}' is passed directly to database execution sink without parameterization.`,
          securityImpact: 'High (SQL Injection Risk)',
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

      if (sqlInfo && !sqlInfo.isPureLiteral) {
        results.push({
          rule: 'QG-SQL-003',
          severity: 'MEDIUM',
          status: 'WARNING',
          confidence: 'LOW',
          title: 'Dynamic SQL Construction with Unknown Origin',
          desc: `Query '${sqlVarName}' is constructed dynamically using string operators, but untrusted input origin could not be confirmed in this scope.`,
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

      if (sqlInfo && sqlInfo.isPureLiteral) {
        results.push({
          rule: 'QG-SQL-006',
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
      }
    });

    for (const [vName, sqlInfo] of sqlVars.entries()) {
      if (processedSqlVars.has(vName)) continue;

      if (sqlInfo.interpolatedTaintedVar) {
        const { name: tVar, info: tInfo } = sqlInfo.interpolatedTaintedVar;
        results.push({
          rule: 'QG-SQL-001',
          severity: 'CRITICAL',
          status: 'VULNERABLE',
          confidence: 'HIGH',
          title: 'Unsafe Dynamic SQL Construction',
          desc: `Untrusted user input ('${tVar}') flows into dynamic SQL string construction for variable '${vName}'.`,
          securityImpact: 'High (SQL Injection Risk)',
          scoreDeduction: 35,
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

    plainSqlQueries.forEach(item => {
      results.push({
        rule: 'QG-SQL-007',
        severity: 'INFO',
        status: 'SAFE',
        confidence: 'HIGH',
        title: 'Plain SQL Query Structure',
        desc: 'Plain SQL syntax identified, but no untrusted user-input data flow or executable Python code was found. Constant SQL query.',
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

    return results;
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
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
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
