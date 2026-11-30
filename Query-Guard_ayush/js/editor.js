/**
 * QueryGuard — Code Editor Controller
 * Manages source code input, statistics, line counting, and editor state.
 */

export class EditorManager {
  constructor(editorElementId = 'codeEditor', statsElementId = 'editorStats') {
    this.editorEl = document.getElementById(editorElementId);
    this.statsEl = document.getElementById(statsElementId);
  }

  /**
   * Initializes input listeners
   * @param {function} onInputCallback Optional callback on code changes
   */
  init(onInputCallback = null) {
    if (this.editorEl) {
      this.editorEl.addEventListener('input', () => {
        this.updateStats();
        if (typeof onInputCallback === 'function') {
          onInputCallback(this.getCode());
        }
      });
      this.updateStats();
    }
  }

  /**
   * Get current editor code
   * @returns {string}
   */
  getCode() {
    return this.editorEl ? this.editorEl.value : '';
  }

  /**
   * Set editor code and update stats
   * @param {string} code
   */
  setCode(code) {
    if (this.editorEl) {
      this.editorEl.value = code || '';
      this.updateStats();
    }
  }

  /**
   * Clear editor textarea and update stats
   */
  clear() {
    if (this.editorEl) {
      this.editorEl.value = '';
      this.updateStats();
    }
  }

  /**
   * Update line count display in editor header
   */
  updateStats() {
    if (!this.statsEl) return;
    const code = this.getCode();
    const lines = code ? code.split('\n').length : 0;
    this.statsEl.textContent = `${lines} lines`;
  }
}
