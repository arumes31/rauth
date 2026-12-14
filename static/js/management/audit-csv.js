// Copy the audit rows currently shown (after search and filters) as CSV.
import { $, $$, toast } from '../console/index.js';

// csvCell quotes every cell and defuses spreadsheet formulas: a leading
// = + - @ (or tab/CR) gets a ' prefix so the cell is read as text.
export function csvCell(v) {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
}

function rowValues(tr) {
    const ts = parseInt(tr.querySelector('time[data-ts]')?.dataset.ts || '0', 10);
    return [
        ts ? new Date(ts * 1000).toISOString() : '',
        tr.cells[1]?.textContent.trim() || '',
        tr.cells[2]?.textContent.trim() || '',
        tr.dataset.detailsIp || '',
        tr.dataset.details || ''
    ];
}

export function initAuditCsv() {
    const btn = $('#auditCopyCsv');
    if (!btn) return;
    btn.addEventListener('click', async () => {
        const rows = $$('tr[data-row]', $(btn.dataset.csv)).filter(tr => !tr.hidden);
        const lines = [['time', 'event', 'user', 'ip', 'details'], ...rows.map(rowValues)]
            .map(r => r.map(csvCell).join(','));
        try {
            await navigator.clipboard.writeText(lines.join('\r\n') + '\r\n');
            toast(`Copied ${rows.length} row(s) as CSV.`);
        } catch (_) {
            toast('Copy failed: the clipboard is not available.', 'error');
        }
    });
}
