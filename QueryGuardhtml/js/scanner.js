/**
 * QueryGuard — Single Code Scanner Orchestrator
 * Coordinates source code scanning, dialect configuration, and error management.
 */

import { QueryGuardEngine } from './analyzer.js';

export class Scanner {
  constructor() {
    this.engine = new QueryGuardEngine();
  }

  /**
   * Run single code scan
   * @param {string} code Source code string
   * @param {string} filename Virtual filename (defaults to 'editor.py')
   * @param {string} dialect Selected SQL dialect (defaults to 'generic')
   * @returns {object} Structured scan results with findings, syntax errors, and metrics
   */
  scan(code, filename = 'editor.py', dialect = 'generic', options = {}) {
    try {
      return this.engine.analyze(code, filename, dialect, options);
    } catch (err) {
      console.error('Scan execution error:', err);
      return {
        filename,
        totalLines: code ? code.split('\n').length : 0,
        queriesDetected: 0,
        securityFindings: [],
        syntaxErrors: [
          {
            rule: 'QG-SYN-001',
            category: 'SYNTAX',
            severity: 'HIGH',
            title: 'Scanner Error',
            message: `Internal scanner exception: ${err.message}`,
            line: 1,
            column: 1,
            snippet: '',
            caretPointer: '^',
            expected: 'Valid source code',
            suggestion: 'Check the input code for malformed syntax.',
            status: 'SCANNER ERROR',
            dataFlow: []
          }
        ],
        semanticFindings: [],
        informationalResults: [],
        findings: [],
        score: 0,
        securityScore: 0,
        validationComplete: false,
        validationNote: `Scanner failed with error: ${err.message}`,
        schemaAvailable: false,
        scoreBreakdown: `Scanner failed with error: ${err.message}`,
        taintMap: new Map()
      };
    }
  }

  /**
   * Access the underlying engine instance
   * @returns {QueryGuardEngine}
   */
  getEngine() {
    return this.engine;
  }
}

// Default singleton instance
export const scannerInstance = new Scanner();
