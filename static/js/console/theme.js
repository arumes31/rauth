// Console colour theme. Loaded as a classic script in <head> so the theme is
// set before first paint. Follows the system setting unless the user picked
// one with the top bar toggle (stored in localStorage).
(function () {
    const KEY = 'rauth-theme';
    const media = window.matchMedia('(prefers-color-scheme: light)');
    const stored = () => { try { return localStorage.getItem(KEY); } catch (_) { return null; } };
    const current = () => stored() || (media.matches ? 'light' : 'dark');
    const apply = () => document.documentElement.setAttribute('data-bs-theme', current());
    apply();
    media.addEventListener('change', apply);

    document.addEventListener('DOMContentLoaded', () => {
        document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
            const sync = () => {
                const next = current() === 'dark' ? 'light' : 'dark';
                const label = `Switch to ${next} theme`;
                btn.title = label;
                btn.setAttribute('aria-label', label);
                btn.querySelector('i').className = next === 'light' ? 'bi bi-sun' : 'bi bi-moon-stars';
            };
            sync();
            btn.addEventListener('click', () => {
                try { localStorage.setItem(KEY, current() === 'dark' ? 'light' : 'dark'); } catch (_) { /* storage blocked */ }
                apply();
                sync();
            });
        });
    });
})();
