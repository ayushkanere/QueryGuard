/**
 * QueryGuard — Advanced SQL Injection Risk Scanner
 * Application Entry Point (ES Module)
 */

import { ui } from './ui.js';
import { EditorManager } from './editor.js';
import { getSample } from './samples.js';
import { scannerInstance } from './scanner.js';
import { renderSingleResults } from './findings.js';
import { exportJSONReport, exportHTMLReport } from './report.js';
import { BatchScanner } from './batch-scanner.js';

class App {
  constructor() {
    this.editor = new EditorManager();
    this.batchScanner = new BatchScanner(scannerInstance);
    this.lastScanResult = null;
  }

  init() {
    // 1. Initialize Code Editor
    this.editor.init();

    // 2. Initialize Batch Project Scanner
    this.batchScanner.init();

    // 3. Attach Navigation Tab Listeners
    const tabButtons = document.querySelectorAll('.tab-btn');
    tabButtons.forEach(btn => {
      btn.addEventListener('click', (e) => {
        const tabId = e.currentTarget.getAttribute('data-tab');
        if (tabId) {
          ui.switchTab(tabId);
        }
      });
    });

    // 4. Attach Sample Selector Listeners
    const sampleButtons = document.querySelectorAll('.btn-sample');
    sampleButtons.forEach(btn => {
      btn.addEventListener('click', (e) => {
        const sampleKey = e.currentTarget.getAttribute('data-sample');
        if (sampleKey) {
          this.loadSample(sampleKey);
        }
      });
    });

    // 5. Attach Action Toolbar Listeners
    const scanBtn = document.getElementById('scanBtn');
    if (scanBtn) {
      scanBtn.addEventListener('click', () => this.runSingleScan());
    }

    const clearBtn = document.getElementById('clearBtn');
    if (clearBtn) {
      clearBtn.addEventListener('click', () => this.clearEditor());
    }

    const dialectSelect = document.getElementById('dialectSelect');
    if (dialectSelect) {
      dialectSelect.addEventListener('change', () => this.runSingleScan());
    }

    const exportJsonBtn = document.getElementById('exportJsonBtn');
    if (exportJsonBtn) {
      exportJsonBtn.addEventListener('click', () => {
        const result = this.lastScanResult || this.getFreshScanResult();
        exportJSONReport(result);
      });
    }

    const exportReportBtn = document.getElementById('exportReportBtn');
    if (exportReportBtn) {
      exportReportBtn.addEventListener('click', () => exportHTMLReport());
    }

    // 6. Load default test sample on startup (matching original behavior)
    this.loadSample('safe_join');
  }

  /**
   * Load test sample by key and trigger immediate scan
   * @param {string} sampleKey
   */
  loadSample(sampleKey) {
    const code = getSample(sampleKey);
    if (!code) return;

    ui.setActiveSampleButton(sampleKey);
    this.editor.setCode(code);
    this.runSingleScan();
  }

  /**
   * Clear editor textarea and reset results
   */
  clearEditor() {
    this.editor.clear();
    ui.clearResults('singleResults');
    ui.setStatus('Cleared');
    ui.clearActiveSampleButtons();
    this.lastScanResult = null;
  }

  /**
   * Run single code scan and render findings
   */
  runSingleScan() {
    const code = this.editor.getCode();
    const dialectSelect = document.getElementById('dialectSelect');
    const dialect = dialectSelect ? dialectSelect.value : 'generic';

    ui.setStatus('Scanning...');
    const result = scannerInstance.scan(code, 'editor.py', dialect);
    this.lastScanResult = result;

    renderSingleResults(result, '#singleResults');
    ui.setStatus('Scan Complete');
  }

  /**
   * Helper to retrieve or calculate scan results for exports
   */
  getFreshScanResult() {
    const code = this.editor.getCode();
    const dialectSelect = document.getElementById('dialectSelect');
    const dialect = dialectSelect ? dialectSelect.value : 'generic';
    return scannerInstance.scan(code, 'queryguard-report.py', dialect);
  }
}

// Bootstrap application on DOM ready
document.addEventListener('DOMContentLoaded', () => {
  const app = new App();
  app.init();
});
