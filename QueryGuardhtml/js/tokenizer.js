/**
 * QueryGuard — Client-Side Lexical Analyzer (SQL Lexer / Tokenizer)
 * Performs lexical analysis of SQL statements into discrete tokens with line and column metadata.
 */

export class SqlLexer {
  constructor(input) {
    this.input = input || '';
    this.pos = 0;
    this.line = 1;
    this.column = 1;
    this.length = this.input.length;

    this.keywords = new Set([
      // Core DQL / Clauses
      'SELECT', 'FROM', 'WHERE', 'JOIN', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'OUTER',
      'CROSS', 'NATURAL', 'STRAIGHT_JOIN', 'ON', 'USING', 'GROUP', 'BY', 'HAVING',
      'ORDER', 'ASC', 'DESC', 'NULLS', 'LAST', 'LIMIT', 'OFFSET', 'FETCH', 'FIRST',
      'NEXT', 'ROW', 'ROWS', 'ONLY', 'WITH', 'TIES', 'RECURSIVE', 'UNION', 'ALL',
      'INTERSECT', 'EXCEPT', 'DISTINCT', 'AS', 'TOP', 'QUALIFY', 'LATERAL',
      // DML / DDL
      'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET', 'DELETE', 'MERGE', 'CREATE',
      'ALTER', 'DROP', 'TRUNCATE', 'TABLE', 'VIEW', 'INDEX', 'SEQUENCE', 'SYNONYM',
      'TEMPORARY', 'TEMP', 'IF', 'EXISTS', 'REPLACE', 'IGNORE', 'ABORT', 'FAIL',
      'ROLLBACK', 'CONFLICT', 'DO', 'NOTHING', 'RETURNING', 'CASCADE', 'RESTRICT',
      // Constraints & Types
      'PRIMARY', 'KEY', 'FOREIGN', 'REFERENCES', 'CONSTRAINT', 'DEFAULT', 'CHECK',
      'UNIQUE', 'AUTOINCREMENT', 'AUTO_INCREMENT',
      'INT', 'INTEGER', 'BIGINT', 'SMALLINT', 'TINYINT', 'VARCHAR', 'VARCHAR2',
      'CHAR', 'TEXT', 'CLOB', 'BLOB', 'BOOLEAN', 'BOOL', 'DATE', 'DATETIME',
      'TIMESTAMP', 'TIME', 'NUMERIC', 'DECIMAL', 'FLOAT', 'DOUBLE', 'REAL',
      'NUMBER', 'JSON', 'JSONB', 'UUID', 'SERIAL', 'BIGSERIAL',
      // Expressions & Operators
      'CASE', 'WHEN', 'THEN', 'ELSE', 'END', 'AND', 'OR', 'NOT', 'XOR', 'IN',
      'BETWEEN', 'LIKE', 'ILIKE', 'GLOB', 'REGEXP', 'RLIKE', 'SIMILAR', 'TO',
      'ESCAPE', 'IS', 'NULL', 'TRUE', 'FALSE', 'UNKNOWN', 'CAST', 'EXTRACT',
      // Window & Dialect
      'OVER', 'PARTITION', 'WINDOW', 'RANGE', 'UNBOUNDED', 'PRECEDING', 'FOLLOWING',
      'CURRENT', 'ROWNUM', 'DUAL', 'MATCHED',
      // Utility
      'EXPLAIN', 'ANALYZE', 'PRAGMA', 'SHOW', 'DESCRIBE', 'USE', 'BEGIN', 'COMMIT'
    ]);
  }

  tokenize() {
    const tokens = [];
    while (this.pos < this.length) {
      const ch = this.input[this.pos];

      if (/\s/.test(ch)) {
        if (ch === '\n') {
          this.line++;
          this.column = 1;
        } else {
          this.column++;
        }
        this.pos++;
        continue;
      }

      // Single-line SQL comment (-- ...)
      if (ch === '-' && this.input[this.pos + 1] === '-') {
        this.pos += 2;
        this.column += 2;
        while (this.pos < this.length && this.input[this.pos] !== '\n') {
          this.pos++;
          this.column++;
        }
        continue;
      }

      // Block comment (/* ... */)
      if (ch === '/' && this.input[this.pos + 1] === '*') {
        const startLine = this.line;
        const startCol = this.column;
        const startPos = this.pos;
        this.pos += 2;
        this.column += 2;
        let closed = false;

        while (this.pos < this.length) {
          if (this.input[this.pos] === '*' && this.input[this.pos + 1] === '/') {
            this.pos += 2;
            this.column += 2;
            closed = true;
            break;
          }
          if (this.input[this.pos] === '\n') {
            this.line++;
            this.column = 1;
          } else {
            this.column++;
          }
          this.pos++;
        }

        if (!closed) {
          tokens.push({
            type: 'UNCLOSED_COMMENT',
            value: '/*',
            line: startLine,
            column: startCol,
            pos: startPos
          });
        }
        continue;
      }

      if (ch === "'" || ch === '"') {
        tokens.push(this.readString(ch));
        continue;
      }

      if (ch === '`') {
        tokens.push(this.readBacktickIdentifier());
        continue;
      }

      if (ch === '[') {
        tokens.push(this.readBracketIdentifier());
        continue;
      }

      // Parameter placeholders: ?, $1, :name, %s/%d/%r, %(name)s
      if (
        ch === '?' ||
        (ch === '$' && /\d/.test(this.input[this.pos + 1])) ||
        (ch === ':' && /[a-zA-Z_]/.test(this.input[this.pos + 1])) ||
        (ch === '%' && (/[sdr]/.test(this.input[this.pos + 1]) || this.input[this.pos + 1] === '('))
      ) {
        tokens.push(this.readParameter());
        continue;
      }

      if (/\d/.test(ch) || (ch === '.' && /\d/.test(this.input[this.pos + 1]))) {
        tokens.push(this.readNumber());
        continue;
      }

      if (/[a-zA-Z_#]/.test(ch)) {
        tokens.push(this.readIdentifierOrKeyword());
        continue;
      }

      if (this.isOperatorChar(ch)) {
        tokens.push(this.readOperator());
        continue;
      }

      if ('(),;.'.includes(ch)) {
        tokens.push({
          type: 'PUNCTUATION',
          value: ch,
          line: this.line,
          column: this.column,
          pos: this.pos
        });
        this.pos++;
        this.column++;
        continue;
      }

      tokens.push({
        type: 'UNKNOWN',
        value: ch,
        line: this.line,
        column: this.column,
        pos: this.pos
      });
      this.pos++;
      this.column++;
    }

    tokens.push({
      type: 'EOF',
      value: '',
      line: this.line,
      column: this.column,
      pos: this.pos
    });

    return tokens;
  }

  readString(quoteChar) {
    const startLine = this.line;
    const startCol = this.column;
    const startPos = this.pos;
    this.pos++;
    this.column++;

    let val = '';
    let closed = false;

    while (this.pos < this.length) {
      const c = this.input[this.pos];
      if (c === '\\') {
        val += this.input[this.pos + 1] || '';
        this.pos += 2;
        this.column += 2;
      } else if (c === quoteChar) {
        if (this.input[this.pos + 1] === quoteChar) {
          val += quoteChar;
          this.pos += 2;
          this.column += 2;
        } else {
          this.pos++;
          this.column++;
          closed = true;
          break;
        }
      } else {
        if (c === '\n') {
          this.line++;
          this.column = 1;
        } else {
          this.column++;
        }
        val += c;
        this.pos++;
      }
    }

    return {
      type: 'STRING',
      value: val,
      raw: this.input.substring(startPos, this.pos),
      quote: quoteChar,
      closed,
      line: startLine,
      column: startCol,
      pos: startPos
    };
  }

  readBacktickIdentifier() {
    const startLine = this.line;
    const startCol = this.column;
    const startPos = this.pos;
    this.pos++;
    this.column++;

    let val = '';
    let closed = false;
    while (this.pos < this.length) {
      const c = this.input[this.pos];
      if (c === '`') {
        this.pos++;
        this.column++;
        closed = true;
        break;
      }
      if (c === '\n') {
        this.line++;
        this.column = 1;
      } else {
        this.column++;
      }
      val += c;
      this.pos++;
    }

    return {
      type: 'IDENTIFIER',
      value: val,
      raw: this.input.substring(startPos, this.pos),
      quoted: true,
      quoteStyle: '`',
      closed,
      line: startLine,
      column: startCol,
      pos: startPos
    };
  }

  readBracketIdentifier() {
    const startLine = this.line;
    const startCol = this.column;
    const startPos = this.pos;
    this.pos++;
    this.column++;

    let val = '';
    let closed = false;
    while (this.pos < this.length) {
      const c = this.input[this.pos];
      if (c === ']') {
        this.pos++;
        this.column++;
        closed = true;
        break;
      }
      if (c === '\n') {
        this.line++;
        this.column = 1;
      } else {
        this.column++;
      }
      val += c;
      this.pos++;
    }

    return {
      type: 'IDENTIFIER',
      value: val,
      raw: this.input.substring(startPos, this.pos),
      quoted: true,
      quoteStyle: '[',
      closed,
      line: startLine,
      column: startCol,
      pos: startPos
    };
  }

  readParameter() {
    const startLine = this.line;
    const startCol = this.column;
    const startPos = this.pos;

    let val = this.input[this.pos];
    this.pos++;
    this.column++;

    // Handle pyformat %(name)s
    if (val === '%' && this.input[this.pos] === '(') {
      val += '(';
      this.pos++;
      this.column++;
      while (this.pos < this.length && this.input[this.pos] !== ')') {
        val += this.input[this.pos];
        this.pos++;
        this.column++;
      }
      if (this.input[this.pos] === ')') {
        val += ')';
        this.pos++;
        this.column++;
        if (this.pos < this.length && /[sdr]/.test(this.input[this.pos])) {
          val += this.input[this.pos];
          this.pos++;
          this.column++;
        }
      }
      return {
        type: 'PARAMETER',
        value: val,
        line: startLine,
        column: startCol,
        pos: startPos
      };
    }

    while (this.pos < this.length && /[a-zA-Z0-9_]/.test(this.input[this.pos])) {
      val += this.input[this.pos];
      this.pos++;
      this.column++;
    }

    return {
      type: 'PARAMETER',
      value: val,
      line: startLine,
      column: startCol,
      pos: startPos
    };
  }

  readNumber() {
    const startLine = this.line;
    const startCol = this.column;
    const startPos = this.pos;

    let val = '';
    while (this.pos < this.length && /[\d.eE+-]/.test(this.input[this.pos])) {
      const c = this.input[this.pos];
      if ((c === '+' || c === '-') && !/[eE]$/.test(val)) {
        break;
      }
      val += c;
      this.pos++;
      this.column++;
    }

    return {
      type: 'NUMBER',
      value: val,
      line: startLine,
      column: startCol,
      pos: startPos
    };
  }

  readIdentifierOrKeyword() {
    const startLine = this.line;
    const startCol = this.column;
    const startPos = this.pos;

    let val = '';
    while (this.pos < this.length && /[a-zA-Z0-9_#$]/.test(this.input[this.pos])) {
      val += this.input[this.pos];
      this.pos++;
      this.column++;
    }

    const upperVal = val.toUpperCase();
    const type = this.keywords.has(upperVal) ? 'KEYWORD' : 'IDENTIFIER';

    return {
      type,
      value: val,
      upperValue: upperVal,
      line: startLine,
      column: startCol,
      pos: startPos
    };
  }

  isOperatorChar(ch) {
    return '=<>!+-*/%|&^~:'.includes(ch);
  }

  readOperator() {
    const startLine = this.line;
    const startCol = this.column;
    const startPos = this.pos;

    let op = this.input[this.pos];
    this.pos++;
    this.column++;

    if (this.pos < this.length) {
      const next = this.input[this.pos];
      const next2 = this.input[this.pos + 1];
      const three = op + next + next2;
      const combo = op + next;
      if (['<=>', '->>'].includes(three)) {
        op = three;
        this.pos += 2;
        this.column += 2;
      } else if (['<=', '>=', '<>', '!=', '||', '&&', '==', '::', '->'].includes(combo)) {
        op = combo;
        this.pos++;
        this.column++;
      }
    }

    return {
      type: 'OPERATOR',
      value: op,
      line: startLine,
      column: startCol,
      pos: startPos
    };
  }
}
