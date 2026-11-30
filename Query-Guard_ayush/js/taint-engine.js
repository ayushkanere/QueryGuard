/**
 * QueryGuard — Data-Flow Taint Tracking Engine
 * Tracks untrusted inputs and computes transitive taint propagation across variable assignments.
 */

export class TaintEngine {
  constructor(customSources = null) {
    this.sourcesList = customSources || [
      'input', 'raw_input', 'sys.argv', 'os.environ', 'os.getenv',
      'request.args', 'request.form', 'request.json', 'request.values',
      'request.GET', 'request.POST', 'flask.request', 'request.params',
      'args.get', 'form.get', 'json.get', 'values.get'
    ];
  }

  /**
   * Layer 3 & 5: Detect input sources and assign initial taints
   * @param {Array<{text: string, startLine: number, endLine: number, rawLines: string[]}>} statements
   * @returns {{assignments: Array, taintMap: Map}}
   */
  detectSourcesAndInitialTaint(statements) {
    const assignments = [];
    const taintMap = new Map();

    statements.forEach(stmt => {
      const lineText = stmt.text;

      const assignMatch = lineText.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$/);
      if (assignMatch) {
        const varName = assignMatch[1];
        const expr = assignMatch[2].trim();

        assignments.push({
          varName,
          expr,
          stmt
        });

        const isSource = this.sourcesList.some(src => expr.includes(src));
        if (isSource) {
          taintMap.set(varName, {
            isTainted: true,
            sourceExpr: expr,
            line: stmt.startLine,
            trace: [
              {
                type: 'source',
                label: 'Untrusted Input Source',
                detail: `${varName} = ${this.truncateSnippet(expr, 40)}`,
                line: stmt.startLine
              }
            ]
          });
        }
      }
    });

    return { assignments, taintMap };
  }

  /**
   * Layer 6: Transitive Taint Propagation Engine
   * Propagates taint across variable re-assignments and string expressions up to 10 iterations.
   * @param {Array} assignments
   * @param {Map} taintMap
   */
  propagateTaint(assignments, taintMap) {
    let changed = true;
    let iterations = 0;

    while (changed && iterations < 10) {
      changed = false;
      iterations++;

      assignments.forEach(assign => {
        const { varName, expr, stmt } = assign;

        if (taintMap.has(varName) && taintMap.get(varName).trace[0].type === 'source') {
          return;
        }

        for (const [taintedVar, taintInfo] of taintMap.entries()) {
          if (!taintInfo.isTainted) continue;

          const varRegex = new RegExp(`\\b${taintedVar}\\b`);
          if (varRegex.test(expr)) {
            const currentTaint = taintMap.get(varName);
            if (!currentTaint) {
              const newTrace = [
                ...taintInfo.trace,
                {
                  type: 'propagation',
                  label: 'Taint Assignment Flow',
                  detail: `${varName} = ${this.truncateSnippet(expr, 40)}`,
                  line: stmt.startLine
                }
              ];

              taintMap.set(varName, {
                isTainted: true,
                sourceExpr: expr,
                line: stmt.startLine,
                trace: newTrace
              });

              changed = true;
            }
          }
        }
      });
    }
  }

  /**
   * Helper to truncate code snippets for clean trace display
   * @param {string} str
   * @param {number} maxLen
   * @returns {string}
   */
  truncateSnippet(str, maxLen = 50) {
    if (!str) return '';
    const clean = str.replace(/\s+/g, ' ').trim();
    return clean.length > maxLen ? clean.substring(0, maxLen) + '...' : clean;
  }
}
