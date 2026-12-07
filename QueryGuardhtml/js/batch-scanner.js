/**
 * QueryGuard — Multi-File Batch Project Scanner
 * Handles file drag-and-drop, asynchronous file reading, multi-file security auditing, and summary tables.
 */

import { escapeHtml } from './dataflow.js';
import { renderSingleResults } from './findings.js';

export class BatchScanner {
  constructor(scannerInstance) {
    this.scanner = scannerInstance;
    this.dropzoneEl = document.getElementById('dropzone');
    this.fileInputEl = document.getElementById('fileInput');
    this.summaryContainerEl = document.getElementById('batchSummary');
    this.detailContainerEl = document.getElementById('batchDetailResults');
    this.lastBatchResults = [];
  }

  /**
   * Initializes event listeners for file input and drag/drop zone
   */
  init() {
    if (this.dropzoneEl && this.fileInputEl) {
      this.dropzoneEl.addEventListener('click', () => {
        this.fileInputEl.click();
      });

      this.dropzoneEl.addEventListener('dragenter', (e) => {
        e.preventDefault();
        this.dropzoneEl.classList.add('drag-over');
      });

      this.dropzoneEl.addEventListener('dragover', (e) => {
        e.preventDefault();
        this.dropzoneEl.classList.add('drag-over');
      });

      this.dropzoneEl.addEventListener('dragleave', () => {
        this.dropzoneEl.classList.remove('drag-over');
      });

      this.dropzoneEl.addEventListener('drop', (e) => {
        e.preventDefault();
        this.dropzoneEl.classList.remove('drag-over');
        const files = e.dataTransfer ? e.dataTransfer.files : null;
        this.processFiles(files);
      });

      this.fileInputEl.addEventListener('change', (e) => {
        const files = e.target.files;
        this.processFiles(files);
        this.fileInputEl.value = '';
      });
    }
  }

  /**
   * Process multiple files
   * @param {FileList|File[]} files
   */
  processFiles(files) {
    if (!files || files.length === 0) return;

    const fileList = Array.from(files).filter(f => {
      const lowerName = f.name.toLowerCase();
      return lowerName.endsWith('.py') || lowerName.endsWith('.sql');
    });
    if (fileList.length === 0) {
      alert('Please select Python (.py) or SQL (.sql) files.');
      return;
    }

    const results = [];
    let pending = fileList.length;

    fileList.forEach(file => {
      const reader = new FileReader();
      reader.onload = (e) => {
        const code = e.target.result;
        const dialectSelect = document.getElementById('dialectSelect');
        const dialect = dialectSelect ? dialectSelect.value : 'generic';

        const res = this.scanner.scan(code, file.name, dialect);
        results.push(res);
        pending--;

        if (pending === 0) {
          this.lastBatchResults = results;
          this.renderBatchResults(results);
        }
      };

      reader.onerror = () => {
        pending--;
        console.error(`Failed to read file: ${file.name}`);
        if (pending === 0) {
          this.lastBatchResults = results;
          this.renderBatchResults(results);
        }
      };

      reader.readAsText(file);
    });
  }

  /**
   * Renders summary table for all scanned files in batch
   * @param {Array<object>} results
   */
  renderBatchResults(results) {
    if (!this.summaryContainerEl) return;

    let html = `
      <h3 class="batch-section-title">Batch Analysis Results (${results.length} File${results.length === 1 ? '' : 's'})</h3>
      <div class="table-scroll">
        <table class="file-table">
          <thead>
            <tr>
              <th>Filename</th>
              <th>Lines</th>
              <th>Queries</th>
              <th>Security Findings</th>
              <th>Syntax / Semantic</th>
              <th>Score</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
    `;

    results.forEach((res, index) => {
      const scoreColor = res.score >= 80
        ? 'var(--text-success)'
        : res.score >= 50
          ? 'var(--text-warning)'
          : 'var(--text-danger)';
      const semanticCount = (res.semanticFindings || []).length;

      html += `
        <tr>
          <td><strong>${escapeHtml(res.filename)}</strong></td>
          <td>${res.totalLines}</td>
          <td>${res.queriesDetected}</td>
          <td>${res.securityFindings.length}</td>
          <td>${res.syntaxErrors.length} / ${semanticCount}</td>
          <td><strong style="color:${scoreColor}">${res.score}/100</strong>${res.validationComplete ? '' : ' <span style="font-size:11px;color:var(--text-muted);">(Partial)</span>'}</td>
          <td>
            <button class="btn-secondary btn-sm" data-batch-index="${index}">
              View Report
            </button>
          </td>
        </tr>
      `;
    });

    html += `</tbody></table></div>`;
    this.summaryContainerEl.innerHTML = html;

    // Attach row inspection buttons
    const viewButtons = this.summaryContainerEl.querySelectorAll('[data-batch-index]');
    viewButtons.forEach(btn => {
      btn.addEventListener('click', (e) => {
        const idx = parseInt(e.currentTarget.getAttribute('data-batch-index'), 10);
        this.showFileDetail(results[idx]);
      });
    });
  }

  /**
   * Displays full detailed scan report for a selected file from the batch
   * @param {object} fileResult
   */
  showFileDetail(fileResult) {
    if (!this.detailContainerEl || !fileResult) return;

    this.detailContainerEl.innerHTML = `
      <div class="batch-detail-panel">
        <h3 class="batch-detail-header">
          <span>Detailed Audit: ${escapeHtml(fileResult.filename)}</span>
          <button id="closeBatchDetailBtn" class="btn-secondary btn-sm">Close Details</button>
        </h3>
        <div id="batchDetailContent"></div>
      </div>
    `;

    renderSingleResults(fileResult, '#batchDetailContent');

    const closeBtn = document.getElementById('closeBatchDetailBtn');
    if (closeBtn) {
      closeBtn.addEventListener('click', () => {
        this.detailContainerEl.innerHTML = '';
      });
    }

    this.detailContainerEl.scrollIntoView({ behavior: 'smooth' });
  }
}
