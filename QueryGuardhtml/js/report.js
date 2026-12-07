/**
 * QueryGuard — Report Generation & Export Module
 * Generates downloadable JSON reports and browser print/PDF export layouts.
 */

/**
 * Exports scan result as a formatted JSON file download
 * @param {object} scanResult Analysis result object
 * @param {string} customFilename Optional output filename
 */
export function exportJSONReport(scanResult, customFilename = null) {
  if (!scanResult) {
    alert('No scan results available to export. Please run a scan first.');
    return;
  }

  const exportData = {
    generator: 'QueryGuard Static Analyzer v2.0',
    exportTimestamp: new Date().toISOString(),
    ...scanResult
  };

  const jsonPayload = JSON.stringify(exportData, null, 2);
  const downloadAnchor = document.createElement('a');
  const filename = customFilename || `queryguard-report-${Date.now()}.json`;

  if (typeof Blob !== 'undefined' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
    const blob = new Blob([jsonPayload], { type: 'application/json;charset=utf-8' });
    const objectUrl = URL.createObjectURL(blob);
    downloadAnchor.setAttribute('href', objectUrl);
    downloadAnchor.setAttribute('download', filename);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  } else {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(jsonPayload);
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', filename);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  }
}

/**
 * Triggers browser print dialog for printing or saving as PDF
 */
export function exportHTMLReport() {
  window.print();
}
