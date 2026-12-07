/**
 * QueryGuard — Client-Side Recursive Descent SQL Syntax & Structural Parser
 * Evaluates parsed tokens against SQL grammar rules, builds a structured AST,
 * and collects syntax and dialect-specific diagnostics with exact line & column metadata.
 */

export class SqlParser {
  constructor(tokens, sqlSource, dialect = 'generic') {
    this.tokens = tokens || [];
    this.sqlSource = sqlSource || '';
    this.dialect = (dialect || 'generic').toLowerCase();
    this.pos = 0;
    this.errors = [];
    this.dialectFindings = [];
    this._reportedTokenPositions = new Set();
  }

  parse() {
    const statements = [];
    const lines = this.sqlSource.split(/\r?\n/);

    // Pre-scan for lexical errors (unclosed comments, unclosed backticks/brackets, unknown tokens)
    for (const tok of this.tokens) {
      if (tok.type === 'UNCLOSED_COMMENT') {
        this.pushErrorAtToken(
          tok,
          'Unterminated block comment (missing closing */)',
          'QG-SYN-002',
          '*/'
        );
      } else if (tok.type === 'IDENTIFIER' && tok.quoted && tok.closed === false) {
        const closing = tok.quoteStyle === '[' ? ']' : '`';
        this.pushErrorAtToken(
          tok,
          `Unterminated quoted identifier (missing closing ${closing})`,
          'QG-SYN-002',
          closing
        );
      } else if (tok.type === 'STRING' && tok.closed === false) {
        this.pushErrorAtToken(
          tok,
          `Unterminated string literal (missing closing ${tok.quote})`,
          'QG-SYN-002',
          tok.quote
        );
      }
    }

    while (!this.isEof()) {
      if (this.matchPunctuation(';')) {
        this.advance();
        continue;
      }

      if (this.matchPunctuation(')')) {
        this.addSyntaxError("Unexpected closing parenthesis ')' without matching '('", 'QG-SYN-002', 'valid statement or semicolon');
        this.advance();
        continue;
      }

      try {
        const stmt = this.parseStatement();
        if (stmt) statements.push(stmt);

        // After parsing a full statement, ensure next token is ';' or EOF
        if (!this.isEof() && !this.matchPunctuation(';')) {
          const extra = this.peek();
          this.addSyntaxError(
            `Unexpected trailing token '${extra.value || extra.type}' after statement`,
            'QG-SYN-001',
            "';' or end of statement"
          );
          this.recoverFromError();
        }
      } catch (err) {
        this.recoverFromError();
      }
    }

    // Check dialect-specific token usages across the token stream
    this.checkTokenDialectCompatibility(lines);

    return { statements, errors: this.errors, dialectFindings: this.dialectFindings };
  }

  peek(offset = 0) {
    return this.tokens[this.pos + offset] || { type: 'EOF', value: '', line: 1, column: 1, pos: 0 };
  }

  advance() {
    const tok = this.peek();
    if (this.pos < this.tokens.length - 1) {
      this.pos++;
    }
    return tok;
  }

  isEof() {
    return this.peek().type === 'EOF';
  }

  matchKeyword(kw, offset = 0) {
    const t = this.peek(offset);
    if (t.type === 'KEYWORD') {
      if (Array.isArray(kw)) {
        return kw.includes(t.upperValue);
      }
      return t.upperValue === kw;
    }
    return false;
  }

  matchPunctuation(p, offset = 0) {
    const t = this.peek(offset);
    return t.type === 'PUNCTUATION' && t.value === p;
  }

  matchOperator(op, offset = 0) {
    const t = this.peek(offset);
    return t.type === 'OPERATOR' && (Array.isArray(op) ? op.includes(t.value) : t.value === op);
  }

  consumeKeyword(kw, expectedMsg) {
    if (this.matchKeyword(kw)) {
      return this.advance();
    }
    this.addSyntaxError(expectedMsg || `Expected keyword '${Array.isArray(kw) ? kw.join(' / ') : kw}'`, 'QG-SYN-003', Array.isArray(kw) ? kw.join(' / ') : kw);
    return null;
  }

  consumePunctuation(p, expectedMsg) {
    if (this.matchPunctuation(p)) {
      return this.advance();
    }
    this.addSyntaxError(expectedMsg || `Expected punctuation '${p}'`, 'QG-SYN-002', p);
    return null;
  }

  pushErrorAtToken(t, message, ruleId = 'QG-SYN-001', expected = '') {
    const key = `${ruleId}:${t.pos}:${t.line}:${t.column}`;
    if (this._reportedTokenPositions.has(key)) return;
    this._reportedTokenPositions.add(key);

    const line = t.line || 1;
    const col = t.column || 1;
    const charPos = t.pos || 0;

    const lines = this.sqlSource.split(/\r?\n/);
    const snippetLine = lines[line - 1] || t.value || '';
    const caretCol = Math.max(0, col - 1);
    const caretPointer = ' '.repeat(caretCol) + '^';
    const suggestion = this.generateSuggestion(t, expected);

    this.errors.push({
      rule: ruleId,
      category: 'SYNTAX',
      severity: 'HIGH',
      title: 'SQL Syntax Error',
      message: `${message}. Found '${t.value || t.type}' at line ${line}, col ${col}.`,
      line,
      column: col,
      charPos,
      snippet: snippetLine,
      caretPointer,
      expected: expected || 'valid SQL token or expression',
      suggestion,
      status: 'SYNTAX ERROR',
      dataFlow: [
        {
          type: 'construction',
          label: 'Syntax Analysis Location',
          detail: `Line ${line}, Col ${col}: ${t.value || t.type}`,
          line
        }
      ]
    });
  }

  addSyntaxError(message, ruleId = 'QG-SYN-001', expected = '') {
    this.pushErrorAtToken(this.peek(), message, ruleId, expected);
  }

  addDialectFinding(tok, ruleId, severity, title, desc, fix = null) {
    const line = tok.line || 1;
    const col = tok.column || 1;
    const lines = this.sqlSource.split(/\r?\n/);
    const snippetLine = lines[line - 1] || tok.value || '';
    const caretPointer = ' '.repeat(Math.max(0, col - 1)) + '^';

    this.dialectFindings.push({
      rule: ruleId,
      category: 'DIALECT',
      severity,
      status: severity === 'HIGH' ? 'DIALECT ERROR' : 'DIALECT WARNING',
      confidence: 'HIGH',
      title,
      desc: `${desc} (Dialect: ${this.dialect.toUpperCase()}, Line ${line}, Col ${col}).`,
      securityImpact: 'None (Compatibility / Portability)',
      scoreDeduction: severity === 'HIGH' ? 20 : 10,
      line,
      column: col,
      snippet: `${snippetLine}\n${caretPointer}`,
      fix,
      dataFlow: [
        {
          type: 'construction',
          label: 'Dialect Compatibility Check',
          detail: `Line ${line}, Col ${col}: ${tok.value || tok.type} in ${this.dialect}`,
          line
        }
      ]
    });
  }

  checkTokenDialectCompatibility() {
    for (let i = 0; i < this.tokens.length; i++) {
      const t = this.tokens[i];
      if (t.type === 'IDENTIFIER' && t.quoted && t.quoteStyle === '`') {
        if (this.dialect === 'postgres' || this.dialect === 'oracle') {
          this.addDialectFinding(
            t,
            'QG-DIA-001',
            'HIGH',
            'Backtick Identifier Not Supported',
            `Backtick-quoted identifier ${t.raw} is invalid in ${this.dialect.toUpperCase()}. Use double quotes "${t.value}" instead.`,
            `Replace ${t.raw} with "${t.value}"`
          );
        } else if (this.dialect === 'generic') {
          this.addDialectFinding(
            t,
            'QG-DIA-002',
            'LOW',
            'MySQL/SQLite Backtick Portability Notice',
            `Backtick-quoted identifier ${t.raw} is MySQL/SQLite-specific and fails in PostgreSQL or Oracle.`,
            `Use standard double quotes "${t.value}" or unquoted identifiers`
          );
        }
      }

      if (t.type === 'IDENTIFIER' && t.quoted && t.quoteStyle === '[') {
        if (['mysql', 'postgres', 'oracle'].includes(this.dialect)) {
          this.addDialectFinding(
            t,
            'QG-DIA-001',
            'HIGH',
            'Bracket Identifier Not Supported',
            `Bracket-quoted identifier ${t.raw} is SQL Server/SQLite-specific and invalid in ${this.dialect.toUpperCase()}.`
          );
        }
      }

      if (t.type === 'OPERATOR' && t.value === '::') {
        if (['mysql', 'sqlite', 'oracle'].includes(this.dialect)) {
          this.addDialectFinding(
            t,
            'QG-DIA-001',
            'HIGH',
            'PostgreSQL Type Cast Operator Not Supported',
            `The '::' cast operator is PostgreSQL-specific and not valid in ${this.dialect.toUpperCase()}.`,
            'Use standard CAST(expression AS target_type)'
          );
        } else if (this.dialect === 'generic') {
          this.addDialectFinding(
            t,
            'QG-DIA-002',
            'LOW',
            'PostgreSQL-Specific Cast Syntax',
            `The '::' cast operator is PostgreSQL-specific and not portable across MySQL, SQLite, or Oracle.`,
            'Use standard CAST(expression AS target_type)'
          );
        }
      }

      if (t.type === 'OPERATOR' && t.value === '<=>') {
        if (this.dialect !== 'mysql') {
          this.addDialectFinding(
            t,
            this.dialect === 'generic' ? 'QG-DIA-002' : 'QG-DIA-001',
            this.dialect === 'generic' ? 'MEDIUM' : 'HIGH',
            'MySQL Null-Safe Equality Operator (<=>)',
            `The '<=>' operator is MySQL-specific and unsupported in ${this.dialect.toUpperCase()}.`,
            'Use standard IS NOT DISTINCT FROM or explicit IS NULL checks'
          );
        }
      }

      if (t.type === 'KEYWORD' && t.upperValue === 'ILIKE') {
        if (['mysql', 'sqlite', 'oracle'].includes(this.dialect)) {
          this.addDialectFinding(
            t,
            'QG-DIA-001',
            'HIGH',
            'ILIKE Operator Not Supported',
            `'ILIKE' is PostgreSQL-specific and is a syntax error in ${this.dialect.toUpperCase()}.`,
            'Use LOWER(column) LIKE LOWER(pattern)'
          );
        } else if (this.dialect === 'generic') {
          this.addDialectFinding(
            t,
            'QG-DIA-002',
            'LOW',
            'PostgreSQL-Specific ILIKE Operator',
            `'ILIKE' is PostgreSQL-specific and not part of ANSI SQL.`,
            'Use LOWER(column) LIKE LOWER(pattern) for portability'
          );
        }
      }

      if (t.type === 'KEYWORD' && (t.upperValue === 'ROWNUM' || t.upperValue === 'DUAL')) {
        if (['mysql', 'postgres', 'sqlite'].includes(this.dialect)) {
          this.addDialectFinding(
            t,
            'QG-DIA-001',
            'HIGH',
            `Oracle-Specific Keyword '${t.upperValue}'`,
            `'${t.upperValue}' is Oracle-specific and is not supported in ${this.dialect.toUpperCase()}.`
          );
        }
      }

      if (t.type === 'KEYWORD' && t.upperValue === 'PRAGMA') {
        if (['mysql', 'postgres', 'oracle'].includes(this.dialect)) {
          this.addDialectFinding(
            t,
            'QG-DIA-001',
            'HIGH',
            'SQLite-Specific PRAGMA Statement',
            `'PRAGMA' is only valid in SQLite and is invalid in ${this.dialect.toUpperCase()}.`
          );
        }
      }
    }
  }

  generateSuggestion(tok, expected) {
    if (expected) {
      return `Expected ${expected} near '${tok.value || tok.type}'. Check SQL statement structure.`;
    }
    if (tok.type === 'UNKNOWN') {
      return `Remove or replace invalid character '${tok.value}'.`;
    }
    if (tok.type === 'STRING' && !tok.closed) {
      return 'Close unterminated string literal.';
    }
    if (tok.type === 'UNCLOSED_COMMENT') {
      return "Add closing '*/' to terminate block comment.";
    }
    return `Review SQL syntax around line ${tok.line}, column ${tok.column}.`;
  }

  recoverFromError() {
    while (!this.isEof()) {
      if (this.matchPunctuation(';')) {
        this.advance();
        break;
      }
      if (this.matchKeyword(['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'ALTER', 'DROP', 'TRUNCATE', 'WITH', 'MERGE'])) {
        break;
      }
      this.advance();
    }
  }

  parseStatement() {
    if (this.matchPunctuation('(') && this.matchKeyword(['SELECT', 'WITH'], 1)) {
      this.advance();
      const inner = this.parseStatement();
      this.consumePunctuation(')');
      if (inner && inner.type === 'SELECT_STATEMENT') {
        while (this.matchKeyword(['UNION', 'INTERSECT', 'EXCEPT'])) {
          const op = this.advance();
          let all = false;
          if (op.upperValue === 'UNION' && this.matchKeyword('ALL')) {
            all = true;
            this.advance();
          }
          let right = null;
          if (this.matchPunctuation('(')) {
            this.advance();
            right = this.parseSelectStatement();
            this.consumePunctuation(')');
          } else {
            right = this.parseSelectStatement();
          }
          inner.setOps.push({ op: op.upperValue, all, right, line: op.line, column: op.column });
        }
        if (this.matchKeyword('ORDER')) {
          this.advance();
          this.consumeKeyword('BY');
          inner.orderBy = this.parseOrderByList();
        }
        if (this.matchKeyword('LIMIT')) {
          this.advance();
          inner.limit = this.parseExpression('LIMIT count');
        }
      }
      return inner;
    }
    if (this.matchKeyword('WITH')) {
      return this.parseWithStatement();
    }
    if (this.matchKeyword('SELECT')) {
      return this.parseSelectStatement();
    }
    if (this.matchKeyword('INSERT')) {
      return this.parseInsertStatement();
    }
    if (this.matchKeyword('UPDATE')) {
      return this.parseUpdateStatement();
    }
    if (this.matchKeyword('DELETE')) {
      return this.parseDeleteStatement();
    }
    if (this.matchKeyword('MERGE')) {
      return this.parseMergeStatement();
    }
    if (this.matchKeyword('CREATE')) {
      return this.parseCreateStatement();
    }
    if (this.matchKeyword('ALTER')) {
      return this.parseAlterStatement();
    }
    if (this.matchKeyword('DROP')) {
      return this.parseDropStatement();
    }
    if (this.matchKeyword('TRUNCATE')) {
      return this.parseTruncateStatement();
    }
    if (this.matchKeyword('PRAGMA')) {
      return this.parsePragmaStatement();
    }

    const t = this.peek();
    this.addSyntaxError(`Unexpected statement start '${t.value || t.type}'`, 'QG-SYN-005', 'SELECT, INSERT, UPDATE, DELETE, CREATE, etc.');
    throw new Error('Parse error');
  }

  parsePragmaStatement() {
    const tok = this.consumeKeyword('PRAGMA');
    this.parseIdentifier('pragma name');
    if (this.matchOperator('=')) {
      this.advance();
      this.parseExpression('pragma value');
    } else if (this.matchPunctuation('(')) {
      this.parseParenthesizedList(() => this.parseExpression('pragma argument'));
    }
    return { type: 'PRAGMA_STATEMENT', line: tok.line, column: tok.column };
  }

  parseWithStatement() {
    const withTok = this.consumeKeyword('WITH');
    let recursive = false;
    if (this.matchKeyword('RECURSIVE')) {
      recursive = true;
      this.advance();
    }

    const ctes = [];
    do {
      const nameTok = this.parseIdentifier('CTE name');
      let columnList = null;
      if (this.matchPunctuation('(')) {
        columnList = [];
        this.parseParenthesizedList(() => {
          const colTok = this.parseIdentifier('column name');
          if (colTok && colTok.value) {
            columnList.push({ name: colTok.value, line: colTok.line, column: colTok.column });
          }
        });
      }
      this.consumeKeyword('AS');
      this.consumePunctuation('(');
      const query = this.parseSelectStatement();
      this.consumePunctuation(')');

      ctes.push({
        name: nameTok ? nameTok.value : '',
        columnList,
        query,
        line: nameTok ? nameTok.line : withTok.line,
        column: nameTok ? nameTok.column : withTok.column
      });
    } while (this.matchPunctuation(',') && this.advance());

    const mainQuery = this.parseStatement();
    return {
      type: 'WITH_STATEMENT',
      recursive,
      ctes,
      mainQuery,
      line: withTok.line,
      column: withTok.column
    };
  }

  parseSelectStatement() {
    const selectTok = this.consumeKeyword('SELECT');
    let distinct = false;
    if (this.matchKeyword('DISTINCT') || this.matchKeyword('ALL')) {
      distinct = this.peek().upperValue === 'DISTINCT';
      this.advance();
    }

    // Check for SQL Server TOP N syntax
    if (this.matchKeyword('TOP')) {
      const topTok = this.advance();
      if (['mysql', 'postgres', 'sqlite', 'oracle'].includes(this.dialect)) {
        this.addDialectFinding(
          topTok,
          'QG-DIA-001',
          'HIGH',
          'T-SQL TOP Clause Not Supported',
          `'SELECT TOP' is SQL Server-specific and invalid in ${this.dialect.toUpperCase()}.`,
          'Use LIMIT n (MySQL/PostgreSQL/SQLite) or FETCH FIRST n ROWS ONLY (Oracle/PostgreSQL)'
        );
      }
      this.parsePrimary('TOP count');
    }

    const items = this.parseSelectItemList();

    const from = [];
    if (this.matchKeyword('FROM')) {
      this.advance();
      this.parseTableReferences(from);
    }

    const joins = [];
    while (this.isJoinStart()) {
      joins.push(this.parseJoinClause());
    }

    let where = null;
    if (this.matchKeyword('WHERE')) {
      this.advance();
      where = this.parseExpression('WHERE condition');
    }

    let groupBy = [];
    if (this.matchKeyword('GROUP')) {
      this.advance();
      this.consumeKeyword('BY');
      groupBy = this.parseExpressionList('GROUP BY expressions');
    }

    let having = null;
    if (this.matchKeyword('HAVING')) {
      this.advance();
      having = this.parseExpression('HAVING condition');
    }

    const setOps = [];
    while (this.matchKeyword(['UNION', 'INTERSECT', 'EXCEPT'])) {
      const op = this.advance();
      let all = false;
      if (op.upperValue === 'UNION' && this.matchKeyword('ALL')) {
        all = true;
        this.advance();
      }
      let right = null;
      if (this.matchPunctuation('(')) {
        this.advance();
        right = this.parseSelectStatement();
        this.consumePunctuation(')');
      } else {
        right = this.parseSelectStatement();
      }
      setOps.push({ op: op.upperValue, all, right, line: op.line, column: op.column });
    }

    let orderBy = [];
    if (this.matchKeyword('ORDER')) {
      this.advance();
      this.consumeKeyword('BY');
      orderBy = this.parseOrderByList();
    }

    let limit = null;
    let offset = null;
    if (this.matchKeyword('LIMIT')) {
      const limitTok = this.advance();
      if (this.dialect === 'oracle') {
        this.addDialectFinding(
          limitTok,
          'QG-DIA-001',
          'HIGH',
          'LIMIT Clause Not Supported in Oracle',
          `'LIMIT' is not standard Oracle SQL syntax.`,
          'Use FETCH FIRST n ROWS ONLY (Oracle 12c+) or WHERE ROWNUM <= n'
        );
      }
      limit = this.parseExpression('LIMIT count');
      if (this.matchKeyword('OFFSET')) {
        this.advance();
        offset = this.parseExpression('OFFSET value');
      } else if (this.matchPunctuation(',')) {
        const commaTok = this.advance();
        if (this.dialect === 'postgres' || this.dialect === 'oracle') {
          this.addDialectFinding(
            commaTok,
            'QG-DIA-001',
            'HIGH',
            'Comma LIMIT Syntax Not Supported',
            `'LIMIT offset, count' comma syntax is MySQL/SQLite-specific and invalid in ${this.dialect.toUpperCase()}.`,
            'Use LIMIT count OFFSET offset'
          );
        } else if (this.dialect === 'generic') {
          this.addDialectFinding(
            commaTok,
            'QG-DIA-002',
            'LOW',
            'Dialect-Specific Comma LIMIT Syntax',
            `'LIMIT offset, count' is MySQL/SQLite-specific and not portable to PostgreSQL or ANSI SQL.`,
            'Use LIMIT count OFFSET offset'
          );
        }
        offset = limit;
        limit = this.parseExpression('LIMIT count');
      }
    } else if (this.matchKeyword('OFFSET')) {
      const offsetTok = this.advance();
      offset = this.parseExpression('OFFSET value');
      if (this.matchKeyword(['ROW', 'ROWS'])) this.advance();
      if (this.matchKeyword('FETCH')) {
        const fetchTok = this.advance();
        if (this.dialect === 'mysql' || this.dialect === 'sqlite') {
          this.addDialectFinding(
            fetchTok,
            'QG-DIA-001',
            'HIGH',
            'FETCH FIRST/NEXT Clause Not Supported',
            `'OFFSET ... FETCH' ANSI pagination is not supported in ${this.dialect.toUpperCase()}.`,
            'Use LIMIT count OFFSET offset'
          );
        }
        if (this.matchKeyword(['FIRST', 'NEXT'])) this.advance();
        limit = this.parseExpression('FETCH count');
        if (this.matchKeyword(['ROW', 'ROWS'])) this.advance();
        if (this.matchKeyword(['ONLY', 'WITH'])) {
          this.advance();
          if (this.matchKeyword('TIES')) this.advance();
        }
      } else if (this.dialect === 'mysql' || this.dialect === 'sqlite') {
        this.addDialectFinding(
          offsetTok,
          'QG-DIA-001',
          'HIGH',
          'Standalone OFFSET Without LIMIT',
          `${this.dialect.toUpperCase()} requires LIMIT before OFFSET.`
        );
      }
    } else if (this.matchKeyword('FETCH')) {
      const fetchTok = this.advance();
      if (this.dialect === 'mysql' || this.dialect === 'sqlite') {
        this.addDialectFinding(
          fetchTok,
          'QG-DIA-001',
          'HIGH',
          'FETCH FIRST/NEXT Clause Not Supported',
          `'FETCH FIRST/NEXT' is not supported in ${this.dialect.toUpperCase()}.`,
          'Use LIMIT count'
        );
      }
      if (this.matchKeyword(['FIRST', 'NEXT'])) this.advance();
      limit = this.parseExpression('FETCH count');
      if (this.matchKeyword(['ROW', 'ROWS'])) this.advance();
      if (this.matchKeyword(['ONLY', 'WITH'])) {
        this.advance();
        if (this.matchKeyword('TIES')) this.advance();
      }
    }

    return {
      type: 'SELECT_STATEMENT',
      distinct,
      items,
      from,
      joins,
      where,
      groupBy,
      having,
      setOps,
      orderBy,
      limit,
      offset,
      line: selectTok ? selectTok.line : 1,
      column: selectTok ? selectTok.column : 1
    };
  }

  parseSelectItemList() {
    const items = [];
    do {
      if (this.matchOperator('*')) {
        const starTok = this.advance();
        items.push({
          isStar: true,
          starTable: null,
          expr: { type: 'STAR_EXPR', table: null, line: starTok.line, column: starTok.column },
          alias: null,
          line: starTok.line,
          column: starTok.column
        });
      } else {
        const expr = this.parseExpression('SELECT item');
        let alias = null;
        if (this.matchKeyword('AS')) {
          this.advance();
          const aliasTok = this.parseIdentifier('alias');
          alias = aliasTok ? aliasTok.value : null;
        } else if (this.isValidImplicitAlias(this.peek())) {
          const aliasTok = this.advance();
          alias = aliasTok.value;
        }

        const isStar = expr && expr.type === 'STAR_EXPR';
        items.push({
          isStar,
          starTable: isStar ? expr.table : null,
          expr,
          alias,
          line: expr ? expr.line : this.peek().line,
          column: expr ? expr.column : this.peek().column
        });
      }
    } while (this.matchPunctuation(',') && this.advance());
    return items;
  }

  isValidImplicitAlias(tok) {
    if (!tok) return false;
    if (tok.type === 'IDENTIFIER') return true;
    if (tok.type === 'STRING' && tok.quote === '"' && ['postgres', 'oracle', 'generic', 'sqlite'].includes(this.dialect)) return true;
    return false;
  }

  parseTableReferences(targetList = []) {
    do {
      targetList.push(this.parseTableReference());
    } while (this.matchPunctuation(',') && this.advance());
    return targetList;
  }

  parseTableReference() {
    const startTok = this.peek();
    let ref;

    if (this.matchPunctuation('(')) {
      this.advance();
      if (this.matchKeyword('SELECT') || this.matchKeyword('WITH')) {
        const subquery = this.parseStatement();
        this.consumePunctuation(')');
        ref = {
          kind: 'SUBQUERY',
          name: null,
          subquery,
          alias: null,
          line: startTok.line,
          column: startTok.column
        };
      } else {
        const nested = [];
        this.parseTableReferences(nested);
        this.consumePunctuation(')');
        ref = nested[0] || { kind: 'TABLE', name: '', alias: null, line: startTok.line, column: startTok.column };
      }
    } else {
      let tableTok = this.parseIdentifier('table name');
      let schemaName = null;
      let tableName = tableTok ? tableTok.value : '';

      // Support schema.table syntax
      if (this.matchPunctuation('.')) {
        this.advance();
        const tblPart = this.parseIdentifier('table name');
        schemaName = tableName;
        tableName = tblPart ? tblPart.value : '';
      }

      ref = {
        kind: 'TABLE',
        schemaName,
        name: tableName,
        alias: null,
        line: tableTok ? tableTok.line : startTok.line,
        column: tableTok ? tableTok.column : startTok.column
      };
    }

    if (this.matchKeyword('AS')) {
      this.advance();
      const aliasTok = this.parseIdentifier('alias');
      ref.alias = aliasTok ? aliasTok.value : null;
    } else if (this.isValidImplicitAlias(this.peek())) {
      const aliasTok = this.advance();
      ref.alias = aliasTok.value;
    }

    return ref;
  }

  isJoinStart() {
    if (this.matchKeyword(['JOIN', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS', 'NATURAL', 'STRAIGHT_JOIN'])) return true;
    return false;
  }

  parseJoinClause() {
    const joinStartTok = this.peek();
    let natural = false;
    let joinType = 'INNER';

    if (this.matchKeyword('NATURAL')) {
      natural = true;
      this.advance();
    }
    if (this.matchKeyword(['INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS'])) {
      joinType = this.advance().upperValue;
      if (this.matchKeyword('OUTER')) {
        this.advance();
        if (joinType === 'FULL' && this.dialect === 'mysql') {
          this.addDialectFinding(
            joinStartTok,
            'QG-DIA-001',
            'HIGH',
            'FULL OUTER JOIN Not Supported in MySQL',
            `MySQL does not support FULL OUTER JOIN natively.`,
            'Emulate using LEFT JOIN UNION RIGHT JOIN'
          );
        }
      } else if (joinType === 'FULL' && this.dialect === 'mysql') {
        this.addDialectFinding(
          joinStartTok,
          'QG-DIA-001',
          'HIGH',
          'FULL JOIN Not Supported in MySQL',
          `MySQL does not support FULL JOIN natively.`,
          'Emulate using LEFT JOIN UNION RIGHT JOIN'
        );
      }
    } else if (this.matchKeyword('STRAIGHT_JOIN')) {
      const sj = this.advance();
      if (this.dialect !== 'mysql') {
        this.addDialectFinding(
          sj,
          this.dialect === 'generic' ? 'QG-DIA-002' : 'QG-DIA-001',
          this.dialect === 'generic' ? 'MEDIUM' : 'HIGH',
          'MySQL-Specific STRAIGHT_JOIN',
          `'STRAIGHT_JOIN' is MySQL-specific and unsupported in ${this.dialect.toUpperCase()}.`
        );
      }
      const tableRef = this.parseTableReference();
      let onExpr = null;
      if (this.matchKeyword('ON')) {
        this.advance();
        onExpr = this.parseExpression('ON condition');
      }
      return { joinType: 'STRAIGHT_JOIN', natural: false, tableRef, onExpr, usingCols: null, line: sj.line, column: sj.column };
    }

    this.consumeKeyword('JOIN');
    const tableRef = this.parseTableReference();

    let onExpr = null;
    let usingCols = null;

    if (this.matchKeyword('ON')) {
      const onTok = this.advance();
      onExpr = this.parseExpression('ON condition');
      if (natural || joinType === 'CROSS') {
        this.pushErrorAtToken(
          onTok,
          `ON clause is not allowed with ${natural ? 'NATURAL' : 'CROSS'} JOIN`,
          'QG-SYN-001',
          'no ON clause'
        );
      }
    } else if (this.matchKeyword('USING')) {
      const usingTok = this.advance();
      usingCols = [];
      this.parseParenthesizedList(() => {
        const c = this.parseIdentifier('column name');
        if (c && c.value) usingCols.push({ name: c.value, line: c.line, column: c.column });
      });
      if (natural || joinType === 'CROSS') {
        this.pushErrorAtToken(
          usingTok,
          `USING clause is not allowed with ${natural ? 'NATURAL' : 'CROSS'} JOIN`,
          'QG-SYN-001',
          'no USING clause'
        );
      }
    }

    return {
      joinType,
      natural,
      tableRef,
      onExpr,
      usingCols,
      line: joinStartTok.line,
      column: joinStartTok.column
    };
  }

  parseOrderByList() {
    const items = [];
    do {
      const expr = this.parseExpression('ORDER BY expression');
      let dir = 'ASC';
      let nulls = null;
      if (this.matchKeyword('ASC') || this.matchKeyword('DESC')) {
        dir = this.advance().upperValue;
      }
      if (this.matchKeyword('NULLS')) {
        const nullsTok = this.advance();
        if (this.dialect === 'mysql') {
          this.addDialectFinding(
            nullsTok,
            'QG-DIA-001',
            'HIGH',
            'NULLS FIRST/LAST Not Supported in MySQL',
            `MySQL does not support 'NULLS FIRST' or 'NULLS LAST' in ORDER BY.`,
            'Order explicitly using IS NULL, e.g. ORDER BY col IS NULL, col'
          );
        }
        if (this.matchKeyword(['FIRST', 'LAST'])) {
          nulls = this.advance().upperValue;
        }
      }
      items.push({ expr, dir, nulls, line: expr ? expr.line : this.peek().line, column: expr ? expr.column : this.peek().column });
    } while (this.matchPunctuation(',') && this.advance());
    return items;
  }

  parseInsertStatement() {
    const insTok = this.consumeKeyword('INSERT');
    if (this.matchKeyword('OR')) {
      const orTok = this.advance();
      if (this.dialect !== 'sqlite') {
        this.addDialectFinding(
          orTok,
          this.dialect === 'generic' ? 'QG-DIA-002' : 'QG-DIA-001',
          this.dialect === 'generic' ? 'MEDIUM' : 'HIGH',
          'SQLite-Specific INSERT OR Conflict Clause',
          `'INSERT OR ...' conflict resolution is SQLite-specific and invalid in ${this.dialect.toUpperCase()}.`,
          'Use INSERT IGNORE (MySQL) or ON CONFLICT (PostgreSQL)'
        );
      }
      if (this.matchKeyword(['REPLACE', 'IGNORE', 'ABORT', 'FAIL', 'ROLLBACK'])) this.advance();
    } else if (this.matchKeyword('IGNORE')) {
      const ignTok = this.advance();
      if (this.dialect !== 'mysql') {
        this.addDialectFinding(
          ignTok,
          this.dialect === 'generic' ? 'QG-DIA-002' : 'QG-DIA-001',
          this.dialect === 'generic' ? 'MEDIUM' : 'HIGH',
          'MySQL-Specific INSERT IGNORE',
          `'INSERT IGNORE' is MySQL-specific and unsupported in ${this.dialect.toUpperCase()}.`
        );
      }
    }

    this.consumeKeyword('INTO');
    const tableRef = this.parseTableReference();

    let columns = null;
    if (this.matchPunctuation('(')) {
      columns = [];
      this.parseParenthesizedList(() => {
        const colTok = this.parseIdentifier('column name');
        if (colTok && colTok.value) columns.push({ name: colTok.value, line: colTok.line, column: colTok.column });
      });
    }

    let valuesLists = [];
    let selectQuery = null;

    if (this.matchKeyword('VALUES')) {
      this.advance();
      do {
        const row = [];
        this.parseParenthesizedList(() => {
          row.push(this.parseExpression('value expression'));
        });
        valuesLists.push(row);
      } while (this.matchPunctuation(',') && this.advance());
    } else if (this.matchKeyword('SELECT') || this.matchKeyword('WITH')) {
      selectQuery = this.parseStatement();
    } else {
      this.addSyntaxError("Expected 'VALUES' or 'SELECT' in INSERT statement", 'QG-SYN-005', 'VALUES / SELECT');
    }

    // Optional ON CONFLICT (PostgreSQL/SQLite) or ON DUPLICATE KEY UPDATE (MySQL) or RETURNING
    if (this.matchKeyword('ON')) {
      while (!this.matchPunctuation(';') && !this.isEof()) {
        this.advance();
      }
    } else if (this.matchKeyword('RETURNING')) {
      const retTok = this.advance();
      if (this.dialect === 'mysql') {
        this.addDialectFinding(
          retTok,
          'QG-DIA-001',
          'HIGH',
          'RETURNING Clause Not Supported in MySQL INSERT',
          `'INSERT ... RETURNING' is supported in PostgreSQL/SQLite/Oracle, not MySQL.`
        );
      }
      this.parseSelectItemList();
    }

    return {
      type: 'INSERT_STATEMENT',
      tableRef,
      columns,
      valuesLists,
      selectQuery,
      line: insTok.line,
      column: insTok.column
    };
  }

  parseUpdateStatement() {
    const updTok = this.consumeKeyword('UPDATE');
    const tableRef = this.parseTableReference();
    this.consumeKeyword('SET');

    const assignments = [];
    do {
      const colTok = this.parseIdentifier('column name');
      let colName = colTok ? colTok.value : '';
      if (this.matchPunctuation('.')) {
        this.advance();
        const subCol = this.parseIdentifier('column name');
        colName = subCol ? subCol.value : colName;
      }
      this.consumeOperator('=');
      const expr = this.parseExpression('value expression');
      assignments.push({
        column: colName,
        expr,
        line: colTok ? colTok.line : updTok.line,
        columnPos: colTok ? colTok.column : updTok.column
      });
    } while (this.matchPunctuation(',') && this.advance());

    let where = null;
    if (this.matchKeyword('WHERE')) {
      this.advance();
      where = this.parseExpression('WHERE condition');
    }

    return {
      type: 'UPDATE_STATEMENT',
      tableRef,
      assignments,
      where,
      line: updTok.line,
      column: updTok.column
    };
  }

  parseDeleteStatement() {
    const delTok = this.consumeKeyword('DELETE');
    if (this.matchKeyword('FROM')) this.advance();
    const tableRef = this.parseTableReference();

    let where = null;
    if (this.matchKeyword('WHERE')) {
      this.advance();
      where = this.parseExpression('WHERE condition');
    }

    return {
      type: 'DELETE_STATEMENT',
      tableRef,
      where,
      line: delTok.line,
      column: delTok.column
    };
  }

  parseCreateStatement() {
    const createTok = this.consumeKeyword('CREATE');
    if (this.matchKeyword('OR') && this.advance()) {
      this.consumeKeyword('REPLACE');
    }
    if (this.matchKeyword(['TEMPORARY', 'TEMP', 'UNIQUE'])) this.advance();

    const objType = this.advance();
    if (this.matchKeyword('IF')) {
      this.advance();
      this.consumeKeyword('NOT');
      this.consumeKeyword('EXISTS');
    }
    const objNameTok = this.parseIdentifier('object name');

    let columns = [];
    let foreignKeys = [];

    if (objType.upperValue === 'TABLE') {
      if (this.matchPunctuation('(')) {
        this.parseParenthesizedList(() => this.parseColumnOrConstraintDef(columns, foreignKeys));
      }
      if (this.matchKeyword('AS')) {
        this.advance();
        this.parseStatement();
      }
      return {
        type: 'CREATE_TABLE_STATEMENT',
        tableName: objNameTok ? objNameTok.value : '',
        columns,
        foreignKeys,
        line: createTok.line,
        column: createTok.column
      };
    } else if (objType.upperValue === 'VIEW') {
      this.consumeKeyword('AS');
      this.parseStatement();
    } else if (objType.upperValue === 'INDEX') {
      this.consumeKeyword('ON');
      this.parseTableReference();
      if (this.matchPunctuation('(')) {
        this.parseParenthesizedList(() => this.parseIdentifier('column name'));
      }
    }

    return { type: 'CREATE_STATEMENT', line: createTok.line, column: createTok.column };
  }

  parseColumnOrConstraintDef(columns = [], foreignKeys = []) {
    if (this.matchKeyword(['PRIMARY', 'FOREIGN', 'CONSTRAINT', 'UNIQUE', 'CHECK'])) {
      const startKw = this.peek().upperValue;
      while (!this.matchPunctuation(',') && !this.matchPunctuation(')') && !this.isEof()) {
        if (this.matchPunctuation('(')) {
          this.parseParenthesizedList(() => this.parseExpression('constraint item'));
        } else {
          this.advance();
        }
      }
      if (startKw === 'FOREIGN') {
        foreignKeys.push({ line: this.peek().line });
      }
    } else {
      const colTok = this.parseIdentifier('column name');
      const typeTok = this.parseIdentifier('data type');
      let dataType = typeTok ? (typeTok.upperValue || typeTok.value.toUpperCase()) : 'UNKNOWN';

      if (this.matchPunctuation('(')) {
        this.parseParenthesizedList(() => this.parseExpression('type param'));
      }

      let notNull = false;
      let primaryKey = false;
      while (!this.matchPunctuation(',') && !this.matchPunctuation(')') && !this.isEof()) {
        if (this.matchKeyword('NOT')) {
          this.advance();
          if (this.matchKeyword('NULL')) {
            notNull = true;
            this.advance();
          }
        } else if (this.matchKeyword('PRIMARY')) {
          this.advance();
          if (this.matchKeyword('KEY')) {
            primaryKey = true;
            this.advance();
          }
        } else if (this.isClauseKeyword(this.peek())) {
          break;
        } else {
          this.advance();
        }
      }

      if (colTok && colTok.value) {
        columns.push({
          name: colTok.value,
          dataType,
          notNull,
          primaryKey,
          line: colTok.line,
          column: colTok.column
        });
      }
    }
  }

  parseAlterStatement() {
    const tok = this.consumeKeyword('ALTER');
    this.parseIdentifier('object type');
    this.parseTableReference();
    while (!this.matchPunctuation(';') && !this.isEof()) {
      this.advance();
    }
    return { type: 'ALTER_STATEMENT', line: tok.line, column: tok.column };
  }

  parseDropStatement() {
    const tok = this.consumeKeyword('DROP');
    if (this.matchKeyword(['TABLE', 'VIEW', 'INDEX', 'SEQUENCE', 'SYNONYM'])) {
      this.advance();
    }
    if (this.matchKeyword('IF') && this.advance()) {
      this.consumeKeyword('EXISTS');
    }
    const obj = this.parseIdentifier('object name');
    return { type: 'DROP_STATEMENT', objectName: obj ? obj.value : '', line: tok.line, column: tok.column };
  }

  parseTruncateStatement() {
    const tok = this.consumeKeyword('TRUNCATE');
    if (this.matchKeyword('TABLE')) this.advance();
    const tableRef = this.parseTableReference();
    return { type: 'TRUNCATE_STATEMENT', tableRef, line: tok.line, column: tok.column };
  }

  parseMergeStatement() {
    const tok = this.consumeKeyword('MERGE');
    this.consumeKeyword('INTO');
    this.parseTableReference();
    this.consumeKeyword('USING');
    this.parseTableReference();
    this.consumeKeyword('ON');
    this.parseExpression('ON condition');
    while (!this.matchPunctuation(';') && !this.isEof()) {
      this.advance();
    }
    return { type: 'MERGE_STATEMENT', line: tok.line, column: tok.column };
  }

  parseExpression(contextName = 'expression') {
    return this.parseLogicalOr(contextName);
  }

  parseLogicalOr(ctx) {
    let left = this.parseLogicalAnd(ctx);
    while (this.matchKeyword('OR')) {
      const opTok = this.advance();
      const right = this.parseLogicalAnd(ctx);
      left = { type: 'BINARY_EXPR', op: 'OR', left, right, line: opTok.line, column: opTok.column };
    }
    return left;
  }

  parseLogicalAnd(ctx) {
    let left = this.parseLogicalNot(ctx);
    while (this.matchKeyword('AND')) {
      const opTok = this.advance();
      const right = this.parseLogicalNot(ctx);
      left = { type: 'BINARY_EXPR', op: 'AND', left, right, line: opTok.line, column: opTok.column };
    }
    return left;
  }

  parseLogicalNot(ctx) {
    if (this.matchKeyword('NOT')) {
      const opTok = this.advance();
      const expr = this.parseLogicalNot(ctx);
      return { type: 'UNARY_EXPR', op: 'NOT', expr, line: opTok.line, column: opTok.column };
    }
    return this.parseComparison(ctx);
  }

  parseComparison(ctx) {
    let left = this.parseAdditive(ctx);

    const t = this.peek();
    if (t.type === 'OPERATOR' && ['=', '<>', '!=', '<', '>', '<=', '>=', '==', '<=>'].includes(t.value)) {
      const opTok = this.advance();
      const right = this.parseAdditive(ctx);
      return { type: 'BINARY_EXPR', op: opTok.value, left, right, line: opTok.line, column: opTok.column };
    }

    if (this.matchKeyword('IS')) {
      const isTok = this.advance();
      let not = false;
      if (this.matchKeyword('NOT')) {
        not = true;
        this.advance();
      }
      if (this.matchKeyword(['NULL', 'TRUE', 'FALSE', 'UNKNOWN'])) {
        this.advance();
      } else {
        this.consumeKeyword('NULL');
      }
      return { type: 'IS_NULL_EXPR', not, left, line: isTok.line, column: isTok.column };
    }

    let negated = false;
    if (this.matchKeyword('NOT') && (this.matchKeyword('IN', 1) || this.matchKeyword('BETWEEN', 1) || this.matchKeyword(['LIKE', 'ILIKE', 'REGEXP', 'RLIKE', 'GLOB'], 1))) {
      negated = true;
      this.advance();
    }

    if (this.matchKeyword('IN')) {
      const inTok = this.advance();
      this.consumePunctuation('(');
      let subquery = null;
      let items = [];
      if (this.matchKeyword('SELECT') || this.matchKeyword('WITH')) {
        subquery = this.parseStatement();
      } else {
        items = this.parseExpressionList('IN list');
      }
      this.consumePunctuation(')');
      return { type: 'IN_EXPR', not: negated, left, subquery, items, line: inTok.line, column: inTok.column };
    }

    if (this.matchKeyword('BETWEEN')) {
      const betTok = this.advance();
      const low = this.parseAdditive(ctx);
      this.consumeKeyword('AND');
      const high = this.parseAdditive(ctx);
      return { type: 'BETWEEN_EXPR', not: negated, left, low, high, line: betTok.line, column: betTok.column };
    }

    if (this.matchKeyword(['LIKE', 'ILIKE', 'REGEXP', 'RLIKE', 'GLOB'])) {
      const opTok = this.advance();
      const right = this.parseAdditive(ctx);
      if (this.matchKeyword('ESCAPE')) {
        this.advance();
        this.parsePrimary('ESCAPE char');
      }
      return { type: 'LIKE_EXPR', not: negated, op: opTok.upperValue, left, right, line: opTok.line, column: opTok.column };
    }

    return left;
  }

  parseAdditive(ctx) {
    let left = this.parseMultiplicative(ctx);
    while (this.matchOperator(['+', '-', '||', '->', '->>'])) {
      const opTok = this.advance();
      const right = this.parseMultiplicative(ctx);
      left = { type: 'BINARY_EXPR', op: opTok.value, left, right, line: opTok.line, column: opTok.column };
    }
    return left;
  }

  parseMultiplicative(ctx) {
    let left = this.parsePrimary(ctx);
    while (this.matchOperator(['*', '/', '%'])) {
      const opTok = this.advance();
      const right = this.parsePrimary(ctx);
      left = { type: 'BINARY_EXPR', op: opTok.value, left, right, line: opTok.line, column: opTok.column };
    }
    return left;
  }

  parsePrimary(ctx) {
    const t = this.peek();

    // Unary +/-
    if (t.type === 'OPERATOR' && (t.value === '+' || t.value === '-')) {
      const opTok = this.advance();
      const expr = this.parsePrimary(ctx);
      return { type: 'UNARY_EXPR', op: opTok.value, expr, line: opTok.line, column: opTok.column };
    }

    if (this.matchKeyword('CASE')) {
      return this.parseCaseExpression();
    }

    if (this.matchKeyword('CAST')) {
      const castTok = this.advance();
      this.consumePunctuation('(');
      const expr = this.parseExpression('CAST expression');
      this.consumeKeyword('AS');
      const typeTok = this.parseIdentifier('data type');
      if (this.matchPunctuation('(')) {
        this.parseParenthesizedList(() => this.parseExpression('type length'));
      }
      this.consumePunctuation(')');
      return {
        type: 'CAST_EXPR',
        expr,
        targetType: typeTok ? typeTok.value.toUpperCase() : '',
        line: castTok.line,
        column: castTok.column
      };
    }

    if (this.matchKeyword('EXISTS')) {
      const exTok = this.advance();
      this.consumePunctuation('(');
      const subquery = this.parseStatement();
      this.consumePunctuation(')');
      return { type: 'EXISTS_EXPR', subquery, line: exTok.line, column: exTok.column };
    }

    if (this.matchPunctuation('(')) {
      const openTok = this.advance();
      if (this.matchKeyword('SELECT') || this.matchKeyword('WITH')) {
        const sub = this.parseStatement();
        this.consumePunctuation(')');
        return { type: 'SUBQUERY_EXPR', subquery: sub, line: openTok.line, column: openTok.column };
      } else {
        const expr = this.parseExpression(ctx);
        this.consumePunctuation(')');
        return expr;
      }
    }

    if (t.type === 'NUMBER') {
      this.advance();
      return { type: 'LITERAL', dataType: 'NUMBER', value: t.value, line: t.line, column: t.column };
    }

    if (t.type === 'STRING') {
      this.advance();
      // In PostgreSQL/Oracle, double quotes represent quoted identifiers
      if (t.quote === '"' && ['postgres', 'oracle'].includes(this.dialect)) {
        if (this.matchPunctuation('.')) {
          this.advance();
          if (this.matchOperator('*')) {
            this.advance();
            return { type: 'STAR_EXPR', table: t.value, line: t.line, column: t.column };
          }
          const colTok = this.parseIdentifier('column name');
          return {
            type: 'COLUMN_REF',
            table: t.value,
            column: colTok ? colTok.value : '',
            line: t.line,
            columnPos: t.column
          };
        }
        return { type: 'COLUMN_REF', table: null, column: t.value, line: t.line, columnPos: t.column };
      }
      return {
        type: 'LITERAL',
        dataType: 'STRING',
        value: t.value,
        quote: t.quote,
        closed: t.closed,
        line: t.line,
        column: t.column
      };
    }

    if (t.type === 'PARAMETER') {
      this.advance();
      return { type: 'PARAMETER', value: t.value, line: t.line, column: t.column };
    }

    if (this.matchKeyword(['NULL', 'TRUE', 'FALSE'])) {
      this.advance();
      const dataType = t.upperValue === 'NULL' ? 'NULL' : 'BOOLEAN';
      return { type: 'LITERAL', dataType, value: t.upperValue, line: t.line, column: t.column };
    }

    // Identifiers and non-clause keywords (or function calls like LEFT(...), RIGHT(...), REPLACE(...))
    const isFunctionLookahead = (t.type === 'IDENTIFIER' || t.type === 'KEYWORD') && this.matchPunctuation('(', 1);
    const isValidIdentKeyword = t.type === 'KEYWORD' && !this.isNonExpressionKeyword(t);

    if (t.type === 'IDENTIFIER' || isFunctionLookahead || isValidIdentKeyword) {
      const id = this.advance();

      if (this.matchPunctuation('.')) {
        this.advance();
        if (this.matchOperator('*')) {
          this.advance();
          return { type: 'STAR_EXPR', table: id.value, line: id.line, column: id.column };
        }
        const colTok = this.parseIdentifier('column name');
        let node = {
          type: 'COLUMN_REF',
          table: id.value,
          column: colTok ? colTok.value : '',
          line: id.line,
          columnPos: id.column
        };
        if (this.matchOperator('::')) {
          this.advance();
          const typeTok = this.parseIdentifier('data type');
          node = { type: 'CAST_EXPR', expr: node, targetType: typeTok ? typeTok.value.toUpperCase() : '', line: id.line, column: id.column };
        }
        return node;
      }

      if (this.matchOperator('::')) {
        this.advance();
        const typeTok = this.parseIdentifier('data type');
        return {
          type: 'CAST_EXPR',
          expr: { type: 'COLUMN_REF', table: null, column: id.value, line: id.line, columnPos: id.column },
          targetType: typeTok ? typeTok.value.toUpperCase() : '',
          line: id.line,
          column: id.column
        };
      }

      if (this.matchPunctuation('(')) {
        const args = [];
        let distinct = false;
        let starArg = false;

        this.parseParenthesizedList(() => {
          if (this.matchOperator('*')) {
            starArg = true;
            const s = this.advance();
            args.push({ type: 'STAR_EXPR', table: null, line: s.line, column: s.column });
          } else {
            if (this.matchKeyword('DISTINCT')) {
              distinct = true;
              this.advance();
            }
            args.push(this.parseExpression('function argument'));
          }
        });

        let overWindow = false;
        if (this.matchKeyword('OVER')) {
          overWindow = true;
          this.advance();
          this.consumePunctuation('(');
          if (this.matchKeyword('PARTITION')) {
            this.advance();
            this.consumeKeyword('BY');
            this.parseExpressionList('PARTITION BY');
          }
          if (this.matchKeyword('ORDER')) {
            this.advance();
            this.consumeKeyword('BY');
            this.parseOrderByList();
          }
          this.consumePunctuation(')');
        }

        return {
          type: 'FUNCTION_CALL',
          name: id.value,
          upperName: (id.upperValue || id.value.toUpperCase()),
          args,
          distinct,
          starArg,
          overWindow,
          line: id.line,
          column: id.column
        };
      }

      return {
        type: 'COLUMN_REF',
        table: null,
        column: id.value,
        line: id.line,
        columnPos: id.column
      };
    }

    if (t.type === 'OPERATOR' && (t.value === '(+)' || t.value === '::')) {
      this.advance();
      return { type: 'OPERATOR_TOKEN', value: t.value, line: t.line, column: t.column };
    }

    this.addSyntaxError(`Unexpected token '${t.value || t.type}' in ${ctx}`, 'QG-SYN-001', 'expression or valid operand');
    throw new Error('Invalid expression');
  }

  parseCaseExpression() {
    const caseTok = this.consumeKeyword('CASE');
    let operand = null;
    if (!this.matchKeyword('WHEN')) {
      operand = this.parseExpression('CASE operand');
    }
    const branches = [];
    while (this.matchKeyword('WHEN')) {
      this.advance();
      const whenExpr = this.parseExpression('WHEN condition');
      this.consumeKeyword('THEN');
      const thenExpr = this.parseExpression('THEN expression');
      branches.push({ whenExpr, thenExpr });
    }
    if (branches.length === 0) {
      this.addSyntaxError('CASE expression must contain at least one WHEN clause', 'QG-SYN-003', 'WHEN');
    }
    let elseExpr = null;
    if (this.matchKeyword('ELSE')) {
      this.advance();
      elseExpr = this.parseExpression('ELSE expression');
    }
    this.consumeKeyword('END');
    return { type: 'CASE_EXPR', operand, branches, elseExpr, line: caseTok.line, column: caseTok.column };
  }

  parseExpressionList(ctx) {
    const list = [];
    do {
      list.push(this.parseExpression(ctx));
    } while (this.matchPunctuation(',') && this.advance());
    return list;
  }

  parseParenthesizedList(itemParser) {
    this.consumePunctuation('(');
    if (!this.matchPunctuation(')')) {
      do {
        itemParser();
      } while (this.matchPunctuation(',') && this.advance());
    }
    this.consumePunctuation(')');
  }

  parseIdentifier(desc) {
    const t = this.peek();
    if (t.type === 'IDENTIFIER' || (t.type === 'KEYWORD' && !this.isClauseKeyword(t))) {
      return this.advance();
    }
    if (t.type === 'STRING' && t.quote === '"' && ['postgres', 'oracle'].includes(this.dialect)) {
      return this.advance();
    }
    this.addSyntaxError(`Expected ${desc || 'identifier'}`, 'QG-SYN-004', desc || 'identifier');
    return null;
  }

  consumeOperator(op) {
    if (this.matchOperator(op)) {
      return this.advance();
    }
    this.addSyntaxError(`Expected operator '${op}'`, 'QG-SYN-001', op);
    return null;
  }

  isClauseKeyword(t) {
    if (!t || t.type !== 'KEYWORD') return false;
    return [
      'SELECT', 'FROM', 'WHERE', 'JOIN', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS', 'NATURAL',
      'GROUP', 'HAVING', 'ORDER', 'LIMIT', 'OFFSET', 'FETCH', 'UNION', 'INTERSECT', 'EXCEPT',
      'SET', 'VALUES', 'ON', 'INTO', 'USING', 'WITH', 'STRAIGHT_JOIN'
    ].includes(t.upperValue);
  }

  isNonExpressionKeyword(t) {
    if (!t || t.type !== 'KEYWORD') return false;
    return this.isClauseKeyword(t) || [
      'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'ALTER', 'DROP', 'TRUNCATE', 'MERGE',
      'AND', 'OR', 'NOT', 'IS', 'IN', 'BETWEEN', 'LIKE', 'ILIKE', 'AS',
      'WHEN', 'THEN', 'ELSE', 'END', 'ASC', 'DESC', 'NULLS', 'FIRST', 'LAST', 'ONLY', 'ROWS', 'ROW'
    ].includes(t.upperValue);
  }
}
