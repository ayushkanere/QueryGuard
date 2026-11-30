/**
 * QueryGuard — Data-Flow Visualization Component
 * Renders source-to-sink data-flow traces step-by-step with status icons and line numbers.
 */

/**
 * Escapes HTML characters to prevent XSS
 * @param {string} str
 * @returns {string}
 */
export function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Render data flow trace timeline HTML
 * @param {Array<{type: string, label: string, detail: string, line: number}>} trace
 * @returns {string} HTML string
 */
export function renderDataFlowTrace(trace) {
  if (!trace || trace.length === 0) {
    return '<div style="font-size:12px;color:var(--text-muted);">No trace available</div>';
  }

  return trace.map((step, idx) => `
    <div class="df-step">
      <div class="df-icon ${escapeHtml(step.type)}">${idx + 1}</div>
      <div class="df-content">
        <div class="df-label">${escapeHtml(step.label)} <span style="font-weight:400;color:var(--text-muted);">(Line ${step.line})</span></div>
        <div class="df-code">${escapeHtml(step.detail)}</div>
      </div>
    </div>
  `).join('');
}
