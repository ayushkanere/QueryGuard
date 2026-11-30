/**
 * QueryGuard — Client-Side Recursive Descent SQL Syntax & Structural Parser
 * Evaluates parsed tokens against SQL grammar rules and builds AST / collects syntax errors.
 */

export class SqlParser {
  constructor(tokens, sqlSource, dialect = 'generic') {
    this.tokens = tokens || [];
    this.sqlSource = sqlSource || '';
    this.dialect = dialect || 'generic';
    this.pos = 0;
    this.errors = [];
  }

  parse() {
    const statements = [];
    while (!this.isEof()) {
      if (this.matchPunctuation(';')) {
        this.advance();
        continue;
      }

      try {
        const stmt = this.parseStatement();
        if (stmt) statements.push(stmt);
      } catch (err) {
        this.recoverFromError();
      }
    }
    return { statements, errors: this.errors };
  }

  peek() {
    return this.tokens[this.pos] || { type: 'EOF', value: '', line: 1, column: 1, pos: 0 };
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

  matchKeyword(kw) {
    const t = this.peek();
    if (t.type === 'KEYWORD') {
      if (Array.isArray(kw)) {
        return kw.includes(t.upperValue);
      }
      return t.upperValue === kw;
    }
    return false;
  }

  matchPunctuation(p) {
    const t = this.peek();
    return t.type === 'PUNCTUATION' && t.value === p;
  }

  matchOperator(op) {
    const t = this.peek();
    return t.type === 'OPERATOR' && (Array.isArray(op) ? op.includes(t.value) : t.value === op);
  }

  consumeKeyword(kw, expectedMsg) {
    if (this.matchKeyword(kw)) {
      return this.advance();
    }
    this.addSyntaxError(expectedMsg || `Expected keyword '${kw}'`, `QG-SYN-003`, kw);
    return null;
  }

  consumePunctuation(p, expectedMsg) {
    if (this.matchPunctuation(p)) {
      return this.advance();
    }
    this.addSyntaxError(expectedMsg || `Expected punctuation '${p}'`, `QG-SYN-002`, p);
    return null;
  }

  addSyntaxError(message, ruleId = 'QG-SYN-001', expected = '') {
    const t = this.peek();
    const line = t.line || 1;
    const col = t.column || 1;
    const charPos = t.pos || 0;

    const lines = this.sqlSource.split('\n');
    const snippetLine = lines[line - 1] || t.value || '';
    const caretCol = Math.max(0, col - 1);
    const caretPointer = ' '.repeat(caretCol) + '^';

    const suggestion = this.generateSuggestion(t, expected);

    this.errors.push({
      rule: ruleId,
      severity: 'ERROR',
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

  generateSuggestion(tok, expected) {
    if (expected) {
      return `Expected ${expected} near '${tok.value || tok.type}'. Check SQL statement structure.`;
    }
    if (tok.type === 'UNKNOWN') {
      return `Remove or replace invalid character '${tok.value}'.`;
    }
    if (tok.type === 'STRING' && !tok.closed) {
      return `Close un-terminated string literal.`;
    }
    return `Review SQL syntax around line ${tok.line}, column ${tok.column}.`;
  }

  recoverFromError() {
    while (!this.isEof()) {
      if (this.matchPunctuation(';')) {
        this.advance();
        break;
      }
      if (this.matchKeyword(['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'ALTER', 'DROP', 'TRUNCATE', 'WITH'])) {
        break;
      }
      this.advance();
    }
  }

  parseStatement() {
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

    const t = this.peek();
    this.addSyntaxError(`Unexpected statement start '${t.value || t.type}'`, 'QG-SYN-005', 'SELECT, INSERT, UPDATE, DELETE, CREATE, etc.');
    throw new Error('Parse error');
  }

  parseWithStatement() {
    this.consumeKeyword('WITH');
    if (this.matchKeyword('RECURSIVE')) {
      this.advance();
    }
    do {
      this.parseIdentifier('CTE name');
      if (this.matchPunctuation('(')) {
        this.parseParenthesizedList(() => this.parseIdentifier('column name'));
      }
      this.consumeKeyword('AS');
      this.consumePunctuation('(');
      this.parseSelectStatement();
      this.consumePunctuation(')');
    } while (this.matchPunctuation(',') && this.advance());

    return this.parseStatement();
  }

  parseSelectStatement() {
    this.consumeKeyword('SELECT');
    if (this.matchKeyword('DISTINCT') || this.matchKeyword('ALL')) {
      this.advance();
    }

    this.parseSelectItemList();

    if (this.matchKeyword('FROM')) {
      this.advance();
      this.parseTableReferences();
    }

    while (this.isJoinStart()) {
      this.parseJoinClause();
    }

    if (this.matchKeyword('WHERE')) {
      this.advance();
      this.parseExpression('WHERE condition');
    }

    if (this.matchKeyword('GROUP')) {
      this.advance();
      this.consumeKeyword('BY');
      this.parseExpressionList('GROUP BY expressions');
    }

    if (this.matchKeyword('HAVING')) {
      this.advance();
      this.parseExpression('HAVING condition');
    }

    if (this.matchKeyword(['UNION', 'INTERSECT', 'EXCEPT'])) {
      const op = this.advance();
      if (op.upperValue === 'UNION' && this.matchKeyword('ALL')) {
        this.advance();
      }
      if (this.matchPunctuation('(')) {
        this.advance();
        this.parseSelectStatement();
        this.consumePunctuation(')');
      } else {
        this.parseSelectStatement();
      }
    }

    if (this.matchKeyword('ORDER')) {
      this.advance();
      this.consumeKeyword('BY');
      this.parseOrderByList();
    }

    if (this.matchKeyword('LIMIT')) {
      this.advance();
      this.parseExpression('LIMIT count');
      if (this.matchKeyword('OFFSET')) {
        this.advance();
        this.parseExpression('OFFSET value');
      } else if (this.matchPunctuation(',')) {
        this.advance();
        this.parseExpression('LIMIT count');
      }
    } else if (this.matchKeyword('OFFSET')) {
      this.advance();
      this.parseExpression('OFFSET value');
      if (this.matchKeyword('FETCH')) {
        this.advance();
        if (this.matchKeyword(['FIRST', 'NEXT'])) this.advance();
        this.parseExpression('FETCH count');
        if (this.matchKeyword(['ROW', 'ROWS'])) this.advance();
        if (this.matchKeyword(['ONLY', 'WITH'])) {
          this.advance();
          if (this.matchKeyword('TIES')) this.advance();
        }
      }
    }

    return { type: 'SELECT_STATEMENT' };
  }

  parseSelectItemList() {
    do {
      if (this.matchOperator('*')) {
        this.advance();
      } else {
        this.parseExpression('SELECT item');
        if (this.matchKeyword('AS')) {
          this.advance();
          this.parseIdentifier('alias');
        } else if (this.peek().type === 'IDENTIFIER' && !this.isClauseKeyword(this.peek())) {
          this.parseIdentifier('alias');
        }
      }
    } while (this.matchPunctuation(',') && this.advance());
  }

  parseTableReferences() {
    do {
      this.parseTableReference();
    } while (this.matchPunctuation(',') && this.advance());
  }

  parseTableReference() {
    if (this.matchPunctuation('(')) {
      this.advance();
      if (this.matchKeyword('SELECT') || this.matchKeyword('WITH')) {
        this.parseSelectStatement();
      } else {
        this.parseTableReferences();
      }
      this.consumePunctuation(')');
    } else {
      this.parseIdentifier('table name');
    }

    if (this.matchKeyword('AS')) {
      this.advance();
      this.parseIdentifier('alias');
    } else if (this.peek().type === 'IDENTIFIER' && !this.isClauseKeyword(this.peek())) {
      this.parseIdentifier('alias');
    }
  }

  isJoinStart() {
    if (this.matchKeyword(['JOIN', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS', 'NATURAL'])) return true;
    if (this.matchKeyword('STRAIGHT_JOIN')) return true;
    return false;
  }

  parseJoinClause() {
    if (this.matchKeyword('NATURAL')) this.advance();
    if (this.matchKeyword(['INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS'])) {
      this.advance();
      if (this.matchKeyword('OUTER')) this.advance();
    }
    this.consumeKeyword('JOIN');

    this.parseTableReference();

    if (this.matchKeyword('ON')) {
      this.advance();
      this.parseExpression('ON condition');
    } else if (this.matchKeyword('USING')) {
      this.advance();
      this.parseParenthesizedList(() => this.parseIdentifier('column name'));
    }
  }

  parseOrderByList() {
    do {
      this.parseExpression('ORDER BY expression');
      if (this.matchKeyword('ASC') || this.matchKeyword('DESC')) {
        this.advance();
      }
      if (this.matchKeyword('NULLS')) {
        this.advance();
        if (this.matchKeyword(['FIRST', 'LAST'])) this.advance();
      }
    } while (this.matchPunctuation(',') && this.advance());
  }

  parseInsertStatement() {
    this.consumeKeyword('INSERT');
    if (this.matchKeyword('OR') && this.dialect === 'sqlite') {
      this.advance();
      if (this.matchKeyword(['REPLACE', 'IGNORE', 'ABORT', 'FAIL', 'ROLLBACK'])) this.advance();
    }
    this.consumeKeyword('INTO');
    this.parseTableReference();

    if (this.matchPunctuation('(')) {
      this.parseParenthesizedList(() => this.parseIdentifier('column name'));
    }

    if (this.matchKeyword('VALUES')) {
      this.advance();
      do {
        this.parseParenthesizedList(() => this.parseExpression('value expression'));
      } while (this.matchPunctuation(',') && this.advance());
    } else if (this.matchKeyword('SELECT') || this.matchKeyword('WITH')) {
      this.parseStatement();
    } else {
      this.addSyntaxError("Expected 'VALUES' or 'SELECT' in INSERT statement", 'QG-SYN-005', 'VALUES / SELECT');
    }

    return { type: 'INSERT_STATEMENT' };
  }

  parseUpdateStatement() {
    this.consumeKeyword('UPDATE');
    this.parseTableReference();
    this.consumeKeyword('SET');
    do {
      this.parseIdentifier('column name');
      this.consumeOperator('=');
      this.parseExpression('value expression');
    } while (this.matchPunctuation(',') && this.advance());

    if (this.matchKeyword('WHERE')) {
      this.advance();
      this.parseExpression('WHERE condition');
    }

    return { type: 'UPDATE_STATEMENT' };
  }

  parseDeleteStatement() {
    this.consumeKeyword('DELETE');
    if (this.matchKeyword('FROM')) this.advance();
    this.parseTableReference();

    if (this.matchKeyword('WHERE')) {
      this.advance();
      this.parseExpression('WHERE condition');
    }

    return { type: 'DELETE_STATEMENT' };
  }

  parseCreateStatement() {
    this.consumeKeyword('CREATE');
    if (this.matchKeyword('OR') && this.advance()) {
      this.consumeKeyword('REPLACE');
    }
    if (this.matchKeyword('UNIQUE')) this.advance();

    const objType = this.advance();
    this.parseIdentifier('object name');

    if (objType.upperValue === 'TABLE') {
      if (this.matchPunctuation('(')) {
        this.parseParenthesizedList(() => this.parseColumnOrConstraintDef());
      }
      if (this.matchKeyword('AS')) {
        this.advance();
        this.parseStatement();
      }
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

    return { type: 'CREATE_STATEMENT' };
  }

  parseColumnOrConstraintDef() {
    if (this.matchKeyword(['PRIMARY', 'FOREIGN', 'CONSTRAINT', 'UNIQUE', 'CHECK'])) {
      while (!this.matchPunctuation(',') && !this.matchPunctuation(')') && !this.isEof()) {
        this.advance();
      }
    } else {
      this.parseIdentifier('column name');
      this.parseIdentifier('data type');
      if (this.matchPunctuation('(')) {
        this.parseParenthesizedList(() => this.parseExpression('type param'));
      }
      while (!this.matchPunctuation(',') && !this.matchPunctuation(')') && !this.isEof()) {
        if (this.isClauseKeyword(this.peek())) break;
        this.advance();
      }
    }
  }

  parseAlterStatement() {
    this.consumeKeyword('ALTER');
    this.parseIdentifier('object type');
    this.parseTableReference();
    while (!this.matchPunctuation(';') && !this.isEof()) {
      this.advance();
    }
    return { type: 'ALTER_STATEMENT' };
  }

  parseDropStatement() {
    this.consumeKeyword('DROP');
    if (this.matchKeyword('TABLE') || this.matchKeyword('VIEW') || this.matchKeyword('INDEX') || this.matchKeyword('SEQUENCE') || this.matchKeyword('SYNONYM')) {
      this.advance();
    }
    if (this.matchKeyword('IF') && this.advance()) {
      this.consumeKeyword('EXISTS');
    }
    this.parseIdentifier('object name');
    return { type: 'DROP_STATEMENT' };
  }

  parseTruncateStatement() {
    this.consumeKeyword('TRUNCATE');
    if (this.matchKeyword('TABLE')) this.advance();
    this.parseTableReference();
    return { type: 'TRUNCATE_STATEMENT' };
  }

  parseMergeStatement() {
    this.consumeKeyword('MERGE');
    this.consumeKeyword('INTO');
    this.parseTableReference();
    this.consumeKeyword('USING');
    this.parseTableReference();
    this.consumeKeyword('ON');
    this.parseExpression('ON condition');
    while (!this.matchPunctuation(';') && !this.isEof()) {
      this.advance();
    }
    return { type: 'MERGE_STATEMENT' };
  }

  parseExpression(contextName = 'expression') {
    return this.parseLogicalOr(contextName);
  }

  parseLogicalOr(ctx) {
    let left = this.parseLogicalAnd(ctx);
    while (this.matchKeyword('OR')) {
      this.advance();
      const right = this.parseLogicalAnd(ctx);
      left = { type: 'BINARY_EXPR', op: 'OR', left, right };
    }
    return left;
  }

  parseLogicalAnd(ctx) {
    let left = this.parseLogicalNot(ctx);
    while (this.matchKeyword('AND')) {
      this.advance();
      const right = this.parseLogicalNot(ctx);
      left = { type: 'BINARY_EXPR', op: 'AND', left, right };
    }
    return left;
  }

  parseLogicalNot(ctx) {
    if (this.matchKeyword('NOT')) {
      this.advance();
      const expr = this.parseLogicalNot(ctx);
      return { type: 'UNARY_EXPR', op: 'NOT', expr };
    }
    return this.parseComparison(ctx);
  }

  parseComparison(ctx) {
    let left = this.parseAdditive(ctx);

    const t = this.peek();
    if (t.type === 'OPERATOR' && ['=', '<>', '!=', '<', '>', '<=', '>=', '=='].includes(t.value)) {
      const op = this.advance().value;
      const right = this.parseAdditive(ctx);
      return { type: 'BINARY_EXPR', op, left, right };
    }

    if (this.matchKeyword('IS')) {
      this.advance();
      let not = false;
      if (this.matchKeyword('NOT')) {
        not = true;
        this.advance();
      }
      this.consumeKeyword('NULL');
      return { type: 'IS_NULL_EXPR', not, left };
    }

    if (this.matchKeyword('IN')) {
      this.advance();
      this.consumePunctuation('(');
      if (this.matchKeyword('SELECT') || this.matchKeyword('WITH')) {
        this.parseSelectStatement();
      } else {
        this.parseExpressionList('IN list');
      }
      this.consumePunctuation(')');
      return { type: 'IN_EXPR', left };
    }

    if (this.matchKeyword('BETWEEN')) {
      this.advance();
      const low = this.parseAdditive(ctx);
      this.consumeKeyword('AND');
      const high = this.parseAdditive(ctx);
      return { type: 'BETWEEN_EXPR', left, low, high };
    }

    if (this.matchKeyword('LIKE') || this.matchKeyword('ILIKE')) {
      const op = this.advance().upperValue;
      const right = this.parseAdditive(ctx);
      return { type: 'LIKE_EXPR', op, left, right };
    }

    return left;
  }

  parseAdditive(ctx) {
    let left = this.parseMultiplicative(ctx);
    while (this.matchOperator(['+', '-', '||'])) {
      const op = this.advance().value;
      const right = this.parseMultiplicative(ctx);
      left = { type: 'BINARY_EXPR', op, left, right };
    }
    return left;
  }

  parseMultiplicative(ctx) {
    let left = this.parsePrimary(ctx);
    while (this.matchOperator(['*', '/', '%'])) {
      const op = this.advance().value;
      const right = this.parsePrimary(ctx);
      left = { type: 'BINARY_EXPR', op, left, right };
    }
    return left;
  }

  parsePrimary(ctx) {
    const t = this.peek();

    if (this.matchKeyword('CASE')) {
      return this.parseCaseExpression();
    }

    if (this.matchKeyword('EXISTS')) {
      this.advance();
      this.consumePunctuation('(');
      this.parseSelectStatement();
      this.consumePunctuation(')');
      return { type: 'EXISTS_EXPR' };
    }

    if (this.matchPunctuation('(')) {
      this.advance();
      if (this.matchKeyword('SELECT') || this.matchKeyword('WITH')) {
        const sub = this.parseSelectStatement();
        this.consumePunctuation(')');
        return sub;
      } else {
        const expr = this.parseExpression(ctx);
        this.consumePunctuation(')');
        return expr;
      }
    }

    if (t.type === 'NUMBER' || t.type === 'STRING' || t.type === 'PARAMETER') {
      return this.advance();
    }

    if (this.matchKeyword('NULL') || this.matchKeyword('TRUE') || this.matchKeyword('FALSE')) {
      return this.advance();
    }

    if (t.type === 'IDENTIFIER' || t.type === 'KEYWORD') {
      const id = this.advance();
      if (this.matchPunctuation('.')) {
        this.advance();
        if (this.matchOperator('*')) {
          this.advance();
        } else {
          this.parseIdentifier('column name');
        }
      } else if (this.matchOperator('::')) { // PostgreSQL casting col::type
        this.advance();
        this.parseIdentifier('data type');
      } else if (this.matchPunctuation('(')) {
        this.parseParenthesizedList(() => {
          if (this.matchOperator('*')) {
            this.advance();
          } else {
            if (this.matchKeyword('DISTINCT')) this.advance();
            this.parseExpression('function argument');
          }
        });
      }
      return id;
    }

    if (t.type === 'OPERATOR' && (t.value === '(+)' || t.value === '::')) {
      return this.advance();
    }

    this.addSyntaxError(`Unexpected token '${t.value || t.type}' in ${ctx}`, 'QG-SYN-001', 'expression or valid operand');
    throw new Error('Invalid expression');
  }

  parseCaseExpression() {
    this.consumeKeyword('CASE');
    if (!this.matchKeyword('WHEN')) {
      this.parseExpression('CASE operand');
    }
    while (this.matchKeyword('WHEN')) {
      this.advance();
      this.parseExpression('WHEN condition');
      this.consumeKeyword('THEN');
      this.parseExpression('THEN expression');
    }
    if (this.matchKeyword('ELSE')) {
      this.advance();
      this.parseExpression('ELSE expression');
    }
    this.consumeKeyword('END');
    return { type: 'CASE_EXPR' };
  }

  parseExpressionList(ctx) {
    do {
      this.parseExpression(ctx);
    } while (this.matchPunctuation(',') && this.advance());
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
    this.addSyntaxError(`Expected ${desc || 'identifier'}`, 'QG-SYN-004', desc || 'identifier');
    return t;
  }

  consumeOperator(op) {
    if (this.matchOperator(op)) {
      return this.advance();
    }
    this.addSyntaxError(`Expected operator '${op}'`, 'QG-SYN-001', op);
  }

  isClauseKeyword(t) {
    if (!t || t.type !== 'KEYWORD') return false;
    return [
      'SELECT', 'FROM', 'WHERE', 'JOIN', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS',
      'GROUP', 'HAVING', 'ORDER', 'LIMIT', 'OFFSET', 'UNION', 'INTERSECT', 'EXCEPT',
      'SET', 'VALUES', 'ON', 'INTO', 'USING', 'WITH'
    ].includes(t.upperValue);
  }
}
