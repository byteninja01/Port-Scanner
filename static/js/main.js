/**
 * main.js — Shared utilities for Q-Guardian
 *
 * FIX: Extracted from duplicated inline code in index.html and result.html.
 * Centralises theme management and common helpers in one place.
 */

// ── Theme Toggle ─────────────────────────────────────────────────────────────
(function initTheme() {
    const saved = localStorage.getItem('spsd_theme');
    if (saved === 'light') {
        document.documentElement.setAttribute('data-theme', 'light');
        const icon = document.getElementById('themeIcon');
        if (icon) icon.className = 'fas fa-moon';
    }
})();

function toggleTheme() {
    const html = document.documentElement;
    const icon = document.getElementById('themeIcon');
    const isDark = html.getAttribute('data-theme') === 'dark';
    html.setAttribute('data-theme', isDark ? 'light' : 'dark');
    if (icon) icon.className = isDark ? 'fas fa-moon' : 'fas fa-sun';
    localStorage.setItem('spsd_theme', isDark ? 'light' : 'dark');
}
