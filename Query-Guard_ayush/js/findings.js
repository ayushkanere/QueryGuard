/**
 * QueryGuard — Findings & Results Renderer
 * Renders metrics cards, security findings, syntax errors, and informational results.
 */

import { renderDataFlowTrace, escapeHtml } from './dataflow.js';

export { escapeHtml };

/**
 * Renders complete scan results into target container element
 * @param {object} result
 * @param {HTMLElement|string} targetContainer
 */
export function renderSingleResults(result, targetContainer) {
  const container = typeof targetContainer === 'string'
    ? document.querySelector(targetContainer)
    : targetContainer;

  if (!container) return;

  const scoreColor = result.score >= 80
    ? 'var(--text-success)'
    : result.score >= 50
      ? 'var(--text-warning)'
      : 'var(--text-danger)';

  let html = `
    <div class="metrics-grid">
      <div class="metric-card">
        <div class="metric-label">Lines Scanned</div>
        <div class="metric-value">${result.totalLines}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">SQL Statements</div>
        <div class="metric-value">${result.queriesDetected}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Security Findings</div>
        <div class="metric-value">${result.securityFindings.length}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">SQL Syntax Errors</div>
        <div class="metric-value" style="color:${result.syntaxErrors.length > 0 ? 'var(--text-danger)' : 'var(--text-success)'}">${result.syntaxErrors.length}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">Security Score</div>
        <div class="metric-value" style="color:${scoreColor}">${result.score}/100</div>
      </div>
    </div>
  `;

  // SECTION 1: Security Analysis
  html += `<div class="findings-header"><div class="findings-title">Security Analysis (${result.securityFindings.length} Finding${result.securityFindings.length === 1 ? '' : 's'})</div></div>`;

  if (result.securityFindings.length === 0) {
    html += `
      <div class="info-card" style="margin-bottom:20px;background:rgba(16, 185, 129, 0.05);border-color:var(--border-success);">
        <div style="display:flex;align-items:center;gap:10px;color:var(--text-success);font-weight:600;font-size:15px;">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          ✓ No SQL injection vulnerabilities detected.
        </div>
        <p style="font-size:13px;color:var(--text-secondary);margin-top:6px;">
          The analyzer found zero unsafe dynamic SQL constructions or security risks in this code.
        </p>
      </div>
    `;
  } else {
    result.securityFindings.forEach(f => {
      html += renderFindingCard(f);
    });
  }

  // SECTION 2: SQL Syntax Analysis
  html += `<div class="findings-header" style="margin-top:24px;"><div class="findings-title">SQL Syntax Analysis (${result.syntaxErrors.length} Error${result.syntaxErrors.length === 1 ? '' : 's'})</div></div>`;

  if (!result.syntaxErrors || result.syntaxErrors.length === 0) {
    html += `
      <div class="info-card" style="margin-bottom:20px;background:rgba(16, 185, 129, 0.05);border-color:var(--border-success);">
        <div style="display:flex;align-items:center;gap:10px;color:var(--text-success);font-weight:600;font-size:15px;">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          ✓ No SQL syntax errors detected.
        </div>
        <p style="font-size:13px;color:var(--text-secondary);margin-top:6px;">
          Lightweight parser confirmed that SQL syntax and structure are grammatically valid.
        </p>
      </div>
    `;
  } else {
    result.syntaxErrors.forEach(err => {
      html += renderSyntaxErrorCard(err);
    });
  }

  // SECTION 3: SQL Analysis Results (Informational Results)
  if (result.informationalResults && result.informationalResults.length > 0) {
    html += `<div class="findings-header" style="margin-top:24px;"><div class="findings-title">Informational Results (${result.informationalResults.length})</div></div>`;

    result.informationalResults.forEach(f => {
      html += renderFindingCard(f);
    });
  }

  container.innerHTML = html;
}

/**
 * Render single syntax error finding card
 * @param {object} err
 * @returns {string} HTML string
 */
export function renderSyntaxErrorCard(err) {
  return `
    <div class="finding-card sev-CRITICAL" style="border-left: 4px solid var(--text-danger);">
      <div class="finding-header-row">
        <span class="badge-sev badge-sev-CRITICAL">SYNTAX ERROR</span>
        <span class="badge-conf">CONFIDENCE: HIGH</span>
        <span class="rule-id">${escapeHtml(err.rule || 'QG-SYN-001')}</span>
      </div>

      <div class="finding-title-text">${escapeHtml(err.title || 'SQL Syntax Error')} — Line ${err.line}, Column ${err.column}</div>
      <div class="finding-desc">${escapeHtml(err.message)}</div>

      <div style="display:flex;gap:24px;margin-bottom:14px;font-size:12px;color:var(--text-secondary);background:var(--surface-2);padding:8px 12px;border-radius:var(--radius-sm);">
        <div><strong>Expected:</strong> ${escapeHtml(err.expected || 'valid SQL token')}</div>
        <div><strong>Suggestion:</strong> ${escapeHtml(err.suggestion)}</div>
      </div>

      <!-- Snippet with Caret Pointer -->
      <div class="snippet-title">Location Snippet & Caret Pointer:</div>
      <pre class="code-block" style="color:var(--text-danger);font-family:var(--font-mono);">${escapeHtml(err.snippet)}\n${escapeHtml(err.caretPointer)}</pre>
    </div>
  `;
}

/**
 * Render single security or informational finding card
 * @param {object} f
 * @returns {string} HTML string
 */
export function renderFindingCard(f) {
  const isInfo = f.severity === 'INFO';
  const statusBadgeText = f.status ? `${f.status} / ${f.severity}` : f.severity;

  return `
    <div class="finding-card sev-${f.severity}">
      <div class="finding-header-row">
        <span class="badge-sev badge-sev-${f.severity}">${escapeHtml(statusBadgeText)}</span>
        <span class="badge-conf">CONFIDENCE: ${escapeHtml(f.confidence)}</span>
        <span class="rule-id">${escapeHtml(f.rule)}</span>
      </div>

      <div class="finding-title-text">${escapeHtml(f.title)} — Line ${f.line}</div>
      <div class="finding-desc">${escapeHtml(f.desc)}</div>

      <div style="display:flex;gap:24px;margin-bottom:14px;font-size:12px;color:var(--text-secondary);background:var(--surface-2);padding:8px 12px;border-radius:var(--radius-sm);">
        <div><strong>Security Impact:</strong> ${escapeHtml(f.securityImpact || (isInfo ? 'None' : 'Potential Vulnerability'))}</div>
        <div><strong>Score Deduction:</strong> ${f.scoreDeduction !== undefined ? f.scoreDeduction : (isInfo ? 0 : 20)}</div>
      </div>

      <!-- Data Flow Visualization Box -->
      ${f.dataFlow && f.dataFlow.length > 0 ? `
      <div class="dataflow-box">
        <div class="dataflow-title">Data-Flow Trace Analysis</div>
        ${renderDataFlowTrace(f.dataFlow)}
      </div>
      ` : ''}

      <!-- Snippet -->
      ${f.snippet ? `
      <div class="snippet-title">Code Snippet:</div>
      <pre class="code-block">${escapeHtml(f.snippet)}</pre>
      ` : ''}

      <!-- Suggested Fix -->
      ${f.fix ? `
        <div class="snippet-title">Suggested Safe Fix:</div>
        <pre class="code-block fix-block">${escapeHtml(f.fix)}</pre>
      ` : ''}
    </div>
  `;
}
