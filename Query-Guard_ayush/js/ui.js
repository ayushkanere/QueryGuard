/**
 * QueryGuard — UI State & Navigation Manager
 * Handles tab navigation, scan status metadata, sample button states, and UI panels.
 */

export class UIManager {
  constructor() {
    this.statusEl = document.getElementById('scanMetaStatus');
  }

  /**
   * Switch active navigation tab and section panel
   * @param {string} tabId 'editor' | 'batch' | 'rules'
   */
  switchTab(tabId) {
    const tabButtons = document.querySelectorAll('.tab-btn');
    const panels = document.querySelectorAll('.panel');

    tabButtons.forEach(btn => {
      const match = btn.getAttribute('data-tab') === tabId || btn.id === `tabBtn-${tabId}`;
      btn.classList.toggle('active', match);
    });

    panels.forEach(panel => {
      const match = panel.id === `tab-${tabId}`;
      panel.classList.toggle('active', match);
    });
  }

  /**
   * Update scan status text display
   * @param {string} statusText
   */
  setStatus(statusText) {
    if (this.statusEl) {
      this.statusEl.textContent = statusText;
    }
  }

  /**
   * Highlights the active sample button in the sample grid
   * @param {string} sampleKey
   */
  setActiveSampleButton(sampleKey) {
    const buttons = document.querySelectorAll('.btn-sample');
    buttons.forEach(btn => {
      const match = btn.getAttribute('data-sample') === sampleKey;
      btn.classList.toggle('active', match);
    });
  }

  /**
   * Clears active states on all sample buttons
   */
  clearActiveSampleButtons() {
    const buttons = document.querySelectorAll('.btn-sample');
    buttons.forEach(btn => btn.classList.remove('active'));
  }

  /**
   * Clears results container contents
   * @param {string} containerId
   */
  clearResults(containerId = 'singleResults') {
    const container = document.getElementById(containerId);
    if (container) {
      container.innerHTML = '';
    }
  }
}

export const ui = new UIManager();
