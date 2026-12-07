/**
 * QueryGuard — UI State & Navigation Manager
 * Handles tab navigation, responsive sidebar drawer, scan status metadata, and sample button states.
 */

const TAB_METADATA = {
  editor: {
    title: 'Single Code Editor',
    subtitle: 'Static Python SQL injection & syntax analysis'
  },
  batch: {
    title: 'Multi-File Project Scanner',
    subtitle: 'Batch audit Python (.py) and SQL (.sql) files locally'
  },
  rules: {
    title: 'Rules & Engine Limitations',
    subtitle: 'Security rules catalog, syntax checks, and scope boundaries'
  }
};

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

    const meta = TAB_METADATA[tabId];
    if (meta) {
      const titleEl = document.getElementById('topbarTitle');
      const subtitleEl = document.getElementById('topbarSubtitle');
      if (titleEl) titleEl.textContent = meta.title;
      if (subtitleEl) subtitleEl.textContent = meta.subtitle;
    }

    this.closeSidebar();
  }

  /**
   * Toggle responsive mobile navigation sidebar
   */
  toggleSidebar() {
    const sidebar = document.getElementById('sidebar');
    const backdrop = document.getElementById('sidebarBackdrop');
    const menuBtn = document.getElementById('mobileMenuBtn');
    if (!sidebar) return;

    const isOpen = sidebar.classList.toggle('open');
    if (backdrop) backdrop.classList.toggle('open', isOpen);
    if (menuBtn) menuBtn.setAttribute('aria-expanded', String(isOpen));
  }

  /**
   * Close responsive mobile navigation sidebar
   */
  closeSidebar() {
    const sidebar = document.getElementById('sidebar');
    const backdrop = document.getElementById('sidebarBackdrop');
    const menuBtn = document.getElementById('mobileMenuBtn');
    if (sidebar) sidebar.classList.remove('open');
    if (backdrop) backdrop.classList.remove('open');
    if (menuBtn) menuBtn.setAttribute('aria-expanded', 'false');
  }

  /**
   * Update scan status text display
   * @param {string} statusText
   */
  setStatus(statusText) {
    const el = this.statusEl || document.getElementById('scanMetaStatus');
    if (el) {
      el.textContent = statusText;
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
