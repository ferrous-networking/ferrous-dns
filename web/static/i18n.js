// UI-only localization. DNS configuration, API enums and user data stay unchanged.
// Locale preference belongs to this browser; there is no server-wide setting.
// English is the source text. Every other language is a catalog in web/static/i18n/,
// served together as /static/i18n/catalogs.js, which registers itself in
// FERROUS_I18N_CATALOGS before this file runs.
(function () {
    'use strict';

    const STORAGE_KEY = 'ferrous_locale';
    const catalogs = window.FERROUS_I18N_CATALOGS || {};
    const LANGUAGES = Object.freeze([
        Object.freeze({tag: 'en', name: 'English'}),
        ...Object.entries(catalogs).map(([tag, catalog]) => Object.freeze({tag, name: catalog.name})),
    ]);

    function browserLanguages() {
        return navigator.languages || [navigator.language || 'en'];
    }

    // Language and script after CLDR likely subtags: fr-CA and fr are both fr-Latn,
    // zh and zh-SG are zh-Hans, and zh-TW is zh-Hant, so it never gets Simplified Chinese.
    function languageScript(tag) {
        try {
            const locale = new Intl.Locale(tag).maximize();
            return `${locale.language}-${locale.script}`;
        } catch (_) {
            return null;
        }
    }

    function supportedTag(language) {
        const wanted = languageScript(language);
        return wanted ? LANGUAGES.find(l => languageScript(l.tag) === wanted)?.tag : undefined;
    }

    function detectLocale() {
        try {
            const saved = localStorage.getItem(STORAGE_KEY);
            if (LANGUAGES.some(l => l.tag === saved)) return saved;
        } catch (_) {
            // Storage may be unavailable in a restricted browsing context.
        }
        for (const language of browserLanguages()) {
            const tag = supportedTag(language);
            if (tag) return tag;
        }
        return 'en';
    }

    // Read once per page load: switching language reloads the page, so a cached value
    // keeps static labels and re-rendered bindings in the same language.
    const current = detectLocale();
    const messages = current === 'en' ? null : catalogs[current].messages;

    // An English interface formats with the browser default, as before localization:
    // a pt-BR browser that lists en-US as a fallback keeps its 24-hour clock. Any other
    // language keeps the browser's region for it, so a fr-CA browser keeps its own dates.
    const formatting = current === 'en' ? undefined
        : browserLanguages().find(l => supportedTag(l) === current) || current;

    function translate(message, parameters = {}) {
        const source = String(message ?? '');
        let translated = source;
        if (messages) {
            const key = Object.hasOwn(messages, source) ? source : source.replace(/\s+/g, ' ').trim();
            if (Object.hasOwn(messages, key)) translated = messages[key];
        }
        return translated.replace(/\{([a-zA-Z0-9_]+)\}/g, (token, name) =>
            Object.hasOwn(parameters, name) ? String(parameters[name]) : token);
    }

    function setLocale(language) {
        if (!LANGUAGES.some(l => l.tag === language)) return false;
        try {
            localStorage.setItem(STORAGE_KEY, language);
        } catch (_) {
            return false;
        }
        // Reload also updates charts, validation messages and native dialogs.
        window.location.reload();
        return true;
    }

    window.FerrousI18n = Object.freeze({
        languages: () => LANGUAGES,
        locale: () => current,
        formatLocale: () => formatting,
        setLocale,
        t: translate,
        number: (value, options) => Number(value).toLocaleString(formatting, options),
        // Replaces toFixed(), which never followed the browser region.
        decimal: (value, places = 1) => Number(value).toLocaleString(current, {
            minimumFractionDigits: places, maximumFractionDigits: places, useGrouping: false,
        }),
        date: (value, options) => new Date(value).toLocaleString(formatting, options),
    });

    // Another tab switched language: reload so this one does not stay half translated.
    if (typeof window.addEventListener === 'function') {
        window.addEventListener('storage', event => {
            if (event.key === STORAGE_KEY && detectLocale() !== current) window.location.reload();
        });
    }

    document.documentElement.lang = current;
    document.addEventListener('DOMContentLoaded', () => {
        const title = document.querySelector('title[data-i18n-title]');
        if (title) document.title = translate(title.dataset.i18nTitle);
    });
})();

// Alpine expressions and page factories share the same stateless translation helper.
function t(message, parameters) {
    return window.FerrousI18n.t(message, parameters);
}

function tn(singular, plural, count) {
    const form = new Intl.PluralRules(window.FerrousI18n.locale()).select(count);
    return t(form === 'one' ? singular : plural, {count: window.FerrousI18n.number(count)});
}
