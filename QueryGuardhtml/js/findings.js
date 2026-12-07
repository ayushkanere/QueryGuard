/**
 * QueryGuard — Findings & Results Renderer
 * Renders metrics cards, security findings, syntax errors, semantic/dialect issues, and informational results.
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

  const semanticFindings = result.semanticFindings || [];
  const syntaxErrors = result.syntaxErrors || [];
  const securityFindings = result.securityFindings || [];

  const scoreColor = result.score >= 80
    ? (result.validationComplete ? 'var(--text-success)' : 'var(--text-primary)')
    : result.score >= 50
      ? 'var(--text-warning)'
      : 'var(--text-danger)';

  const validationLabel = result.validationComplete ? 'Complete (Schema Checked)' : 'Partial (Static Only)';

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
        <div class="metric-value" style="color:${securityFindings.length > 0 ? 'var(--text-danger)' : 'var(--text-success)'}">${securityFindings.length}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">SQL Syntax / Semantic</div>
        <div class="metric-value" style="color:${(syntaxErrors.length + semanticFindings.length) > 0 ? 'var(--text-warning)' : 'var(--text-success)'}">${syntaxErrors.length} / ${semanticFindings.length}</div>
      </div>
      <div class="metric-card">
        <div class="metric-label">${result.validationComplete ? 'Overall Score' : 'Static Check Score'}</div>
        <div class="metric-value" style="color:${scoreColor}">${result.score}/100</div>
        <div class="metric-subtext">${escapeHtml(validationLabel)}</div>
      </div>
    </div>
  `;

  if (!result.validationComplete && result.validationNote) {
    html += `
      <div class="info-card status-banner status-partial">
        <div class="status-banner-title">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <circle cx="12" cy="12" r="10"></circle>
            <line x1="12" y1="8" x2="12" y2="12"></line>
            <line x1="12" y1="16" x2="12.01" y2="16"></line>
          </svg>
          Validation Scope: ${escapeHtml(result.validationNote)}
        </div>
        <p class="status-banner-desc">
          Static score reflects only checks possible on the supplied source; add CREATE TABLE DDL definitions to enable schema-backed table, column, and type verification.
        </p>
      </div>
    `;
  }

  // SECTION 1: Security Analysis
  html += `<div class="findings-header"><div class="findings-title">Security Analysis (${securityFindings.length} Finding${securityFindings.length === 1 ? '' : 's'})</div></div>`;

  if (securityFindings.length === 0) {
    html += `
      <div class="info-card status-banner status-safe">
        <div class="status-banner-title">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          No SQL injection vulnerabilities detected
        </div>
        <p class="status-banner-desc">
          The analyzer found zero unsafe dynamic SQL constructions or security risks in this code.
        </p>
      </div>
    `;
  } else {
    securityFindings.forEach(f => {
      html += renderFindingCard(f);
    });
  }

  // SECTION 2: SQL Syntax Analysis
  html += `<div class="findings-header"><div class="findings-title">SQL Syntax Analysis (${syntaxErrors.length} Error${syntaxErrors.length === 1 ? '' : 's'})</div></div>`;

  if (syntaxErrors.length === 0) {
    html += `
      <div class="info-card status-banner status-safe">
        <div class="status-banner-title">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          No SQL syntax errors detected
        </div>
        <p class="status-banner-desc">
          ${result.queriesDetected > 0 ? 'SQL parser verified the syntax structure of parsed static queries.' : 'No static SQL statements were parsed for syntax.'}
        </p>
      </div>
    `;
  } else {
    syntaxErrors.forEach(err => {
      html += renderSyntaxErrorCard(err);
    });
  }

  // SECTION 3: SQL Semantic & Dialect Analysis
  html += `<div class="findings-header"><div class="findings-title">SQL Semantic &amp; Dialect Analysis (${semanticFindings.length} Issue${semanticFindings.length === 1 ? '' : 's'})</div></div>`;

  if (semanticFindings.length === 0) {
    html += `
      <div class="info-card status-banner status-safe">
        <div class="status-banner-title">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
          No semantic or dialect issues detected
        </div>
        <p class="status-banner-desc">
          ${result.schemaAvailable
            ? 'All checked table references, columns, joins, GROUP BY clauses, CTEs, subqueries, functions, and types passed validation.'
            : 'Intra-query checks (GROUP BY, JOINs, CTEs, subqueries, functions, dialect rules) passed; schema table/column existence requires CREATE TABLE DDL.'}
        </p>
      </div>
    `;
  } else {
    semanticFindings.forEach(f => {
      html += renderFindingCard(f);
    });
  }

  // SECTION 4: SQL Analysis Results (Informational Results)
  if (result.informationalResults && result.informationalResults.length > 0) {
    html += `<div class="findings-header"><div class="findings-title">Informational Results (${result.informationalResults.length})</div></div>`;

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
    <div class="finding-card sev-CRITICAL">
      <div class="finding-header-row">
        <span class="badge-sev badge-sev-CRITICAL">SYNTAX ERROR</span>
        <span class="badge-conf">SEVERITY: ${escapeHtml(err.severity || 'HIGH')}</span>
        <span class="rule-id">${escapeHtml(err.rule || 'QG-SYN-001')}</span>
      </div>

      <div class="finding-title-text">${escapeHtml(err.title || 'SQL Syntax Error')} — Line ${err.line}, Column ${err.column}</div>
      <div class="finding-desc">${escapeHtml(err.message)}</div>

      <div class="finding-meta-bar">
        <div><strong>Category:</strong> Syntax Error</div>
        <div><strong>Expected:</strong> ${escapeHtml(err.expected || 'valid SQL token')}</div>
        <div><strong>Suggestion:</strong> ${escapeHtml(err.suggestion)}</div>
      </div>

      <!-- Snippet with Caret Pointer -->
      <div class="snippet-title">Location Snippet &amp; Caret Pointer</div>
      <pre class="code-block syntax-error-block">${escapeHtml(err.snippet)}\n${escapeHtml(err.caretPointer)}</pre>
    </div>
  `;
}

/**
 * Render single security, semantic, dialect, or informational finding card
 * @param {object} f
 * @returns {string} HTML string
 */
export function renderFindingCard(f) {
  const isInfo = f.severity === 'INFO';
  const statusBadgeText = f.status ? `${f.status} / ${f.severity}` : f.severity;
  const categoryLabel = f.category === 'SECURITY'
    ? 'Security Vulnerability'
    : f.category === 'DIALECT'
      ? 'Dialect Compatibility'
      : f.category === 'SEMANTIC'
        ? 'Semantic Validation'
        : 'Informational';

  return `
    <div class="finding-card sev-${f.severity}">
      <div class="finding-header-row">
        <span class="badge-sev badge-sev-${f.severity}">${escapeHtml(statusBadgeText)}</span>
        <span class="badge-conf">CONFIDENCE: ${escapeHtml(f.confidence || 'HIGH')}</span>
        <span class="rule-id">${escapeHtml(f.rule)}</span>
      </div>

      <div class="finding-title-text">${escapeHtml(f.title)} — Line ${f.line}${f.column ? `, Column ${f.column}` : ''}</div>
      <div class="finding-desc">${escapeHtml(f.desc)}</div>

      <div class="finding-meta-bar">
        <div><strong>Category:</strong> ${escapeHtml(categoryLabel)}</div>
        <div><strong>Impact:</strong> ${escapeHtml(f.securityImpact || (isInfo ? 'None' : 'Potential Issue'))}</div>
        <div><strong>Score Deduction:</strong> ${f.scoreDeduction !== undefined ? f.scoreDeduction : (isInfo ? 0 : 10)}</div>
      </div>

      <!-- Data Flow Visualization Box -->
      ${f.dataFlow && f.dataFlow.length > 0 ? `
      <div class="dataflow-box">
        <div class="dataflow-title">Data-Flow / Validation Trace</div>
        ${renderDataFlowTrace(f.dataFlow)}
      </div>
      ` : ''}

      <!-- Snippet -->
      ${f.snippet ? `
      <div class="snippet-title">Code Snippet</div>
      <pre class="code-block">${escapeHtml(f.snippet)}</pre>
      ` : ''}

      <!-- Suggested Fix -->
      ${f.fix ? `
        <div class="snippet-title">Suggested Fix</div>
        <pre class="code-block fix-block">${escapeHtml(f.fix)}</pre>
      ` : ''}
    </div>
  `;
}
