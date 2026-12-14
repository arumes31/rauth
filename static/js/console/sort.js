// Sortable tables: a click on <th data-sort> orders the [data-row] rows of its
// table by the matching cells' data-sort-value (numbers numerically, text
// case-insensitively) and sets aria-sort on the header.
import { $$ } from './dom.js';

function sortBy(th, dir) {
    const table = th.closest('table');
    const col = th.cellIndex;
    const tbody = table.tBodies[0];
    const key = row => row.cells[col]?.dataset.sortValue ?? row.cells[col]?.textContent.trim() ?? '';
    const rows = $$('[data-row]', tbody);
    const numeric = rows.every(r => key(r) !== '' && !isNaN(key(r)));
    rows.sort((a, b) => {
        const x = key(a), y = key(b);
        const cmp = numeric ? x - y : x.localeCompare(y, undefined, { sensitivity: 'base' });
        return dir === 'ascending' ? cmp : -cmp;
    });
    const tail = $$('[data-filter-empty]', tbody)[0] || null;
    rows.forEach(r => tbody.insertBefore(r, tail));
    $$('th[data-sort]', table).forEach(h => h.removeAttribute('aria-sort'));
    th.setAttribute('aria-sort', dir);
}

export function initSort() {
    $$('th[data-sort]').forEach(th => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'th-sort';
        btn.textContent = th.textContent.trim();
        th.replaceChildren(btn);
        btn.addEventListener('click', () => sortBy(th, th.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending'));
    });
}
