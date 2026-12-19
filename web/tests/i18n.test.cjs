// Localization runtime and catalog checks: node --test web/tests/i18n.test.cjs
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const assets = path.join(root, 'web/static');
const catalogDir = path.join(assets, 'i18n');
// The server serves every catalog as one script (`/static/i18n/catalogs.js`); a
// Rust test in web.rs keeps that list equal to this directory.
const catalogFiles = fs.readdirSync(catalogDir).filter(f => f.endsWith('.js')).sort();
const catalogSource = catalogFiles.map(f => fs.readFileSync(path.join(catalogDir, f), 'utf8')).join('\n');
const runtimeSource = fs.readFileSync(path.join(assets, 'i18n.js'), 'utf8');
const catalogs = vm.runInNewContext('const window = globalThis;\n' + catalogSource + '\nFERROUS_I18N_CATALOGS');

function browser({saved, languages = ['en-US'], storageBlocked = false} = {}) {
    const storage = new Map(saved ? [['ferrous_locale', saved]] : []);
    const listeners = {};
    const windowListeners = {};
    let reloads = 0;
    const context = vm.createContext({
        addEventListener: (name, handler) => { windowListeners[name] = handler; },
        navigator: {languages, language: languages[0]},
        localStorage: {
            getItem: key => {
                if (storageBlocked) throw new Error('Storage denied');
                return storage.get(key) ?? null;
            },
            setItem: (key, value) => {
                if (storageBlocked) throw new Error('Storage denied');
                storage.set(key, value);
            },
        },
        document: {
            documentElement: {},
            addEventListener: (name, handler) => { listeners[name] = handler; },
            querySelector: () => ({dataset: {i18nTitle: 'Ferrous DNS - Login'}}),
        },
        location: {reload: () => reloads++},
    });
    context.window = context;
    vm.runInContext(catalogSource + '\n' + runtimeSource, context);
    return {context, storage, listeners, windowListeners, reloads: () => reloads};
}

test('every catalog registers a native language name and a frozen message table', () => {
    assert.deepEqual(catalogFiles, ['fr.js', 'zh-CN.js']);
    for (const file of catalogFiles) {
        const tag = file.slice(0, -'.js'.length);
        assert.ok(Object.hasOwn(catalogs, tag), `${file} must register itself as ${tag}`);
        assert.ok(catalogs[tag].name.length > 0, tag);
        assert.ok(Object.isFrozen(catalogs[tag]) && Object.isFrozen(catalogs[tag].messages), tag);
    }
    const {context} = browser();
    assert.deepEqual(JSON.parse(JSON.stringify(context.FerrousI18n.languages())), [
        {tag: 'en', name: 'English'},
        {tag: 'fr', name: 'Français'},
        {tag: 'zh-CN', name: '简体中文'},
    ]);
});

test('the browser language picks the catalog by language and script', () => {
    const cases = [
        [['fr-CA', 'en'], 'fr'],
        [['fr-Latn-FR'], 'fr'],
        [['de-DE', 'fr'], 'fr'],
        [['de-DE', 'en-GB', 'fr'], 'en'],
        [['pt-BR', 'not a language tag'], 'en'],
        [['zh-CN'], 'zh-CN'],
        [['zh'], 'zh-CN'],
        [['zh-Hans-CN'], 'zh-CN'],
        [['zh-SG', 'en'], 'zh-CN'],
        // A Traditional Chinese tag never matches Simplified Chinese; a bare zh in the
        // same list does, since CLDR reads zh as zh-Hans.
        [['zh-TW', 'en-US'], 'en'],
        [['zh-HK'], 'en'],
        [['zh-Hant'], 'en'],
        [['de-DE', 'zh-TW', 'fr'], 'fr'],
        [['zh-TW', 'zh', 'en'], 'zh-CN'],
    ];
    for (const [languages, expected] of cases) {
        const {context} = browser({languages});
        assert.equal(context.FerrousI18n.locale(), expected, JSON.stringify(languages));
        assert.equal(context.document.documentElement.lang, expected, JSON.stringify(languages));
    }
    assert.equal(browser({languages: ['fr-FR']}).context.t('Sign In'), 'Se connecter');
    assert.equal(browser({languages: ['zh-CN']}).context.t('Sign In'), catalogs['zh-CN'].messages['Sign In']);
});

test('saved language overrides the browser and survives page navigation', () => {
    const {context} = browser({saved: 'en', languages: ['fr-FR']});
    assert.equal(context.t('Settings'), 'Settings');
    const french = browser({saved: 'fr', languages: ['en-US']});
    assert.equal(french.context.t('Settings'), 'Paramètres');
    const chinese = browser({saved: 'zh-CN', languages: ['fr-FR']});
    assert.equal(chinese.context.t('Settings'), '设置');
});

test('unsupported preferences and browser languages fall back to English', () => {
    for (const saved of ['invalid', 'zh', 'zh-TW', 'FR']) {
        const {context} = browser({saved, languages: ['de-DE']});
        assert.equal(context.FerrousI18n.locale(), 'en', saved);
        assert.equal(context.t('Query Log'), 'Query Log', saved);
    }
});

test('changing language stores the preference and reloads once', () => {
    const b = browser();
    assert.equal(b.context.FerrousI18n.setLocale('fr'), true);
    assert.equal(b.storage.get('ferrous_locale'), 'fr');
    assert.equal(b.reloads(), 1);
    assert.equal(b.context.FerrousI18n.setLocale('xx'), false);
    assert.equal(b.reloads(), 1);
});

test('blocked browser storage does not break login or trigger a reload loop', () => {
    const b = browser({storageBlocked: true, languages: ['fr-FR']});
    assert.equal(b.context.t('Sign In'), 'Se connecter');
    assert.equal(b.context.FerrousI18n.setLocale('en'), false);
    assert.equal(b.reloads(), 0);
});

test('unknown technical diagnostics and user data are preserved', () => {
    for (const saved of Object.keys(catalogs)) {
        const {context} = browser({saved});
        for (const value of ['my-custom-group', 'example.test', 'SERVFAIL: upstream disconnected', '__proto__']) {
            assert.equal(context.t(value), value, saved);
        }
    }
});

test('placeholders preserve literal replacement syntax and never evaluate data', () => {
    const {context} = browser({saved: 'fr'});
    const hostile = '<img src=x onerror=alert(1)>$&{1}';
    assert.equal(context.t('Group {0}', {0: hostile}), 'Groupe ' + hostile);
    assert.equal(context.t('Group {0}'), 'Groupe {0}');
});

test('plurals follow each language: French one/other from 0, English one at 1, Chinese a single form', () => {
    const fr = browser({saved: 'fr'}).context;
    const en = browser({saved: 'en'}).context;
    const zh = browser({saved: 'zh-CN'}).context;
    assert.equal(fr.tn('{count} group', '{count} groups', 0), '0 groupe');
    assert.equal(fr.tn('{count} group', '{count} groups', 1), '1 groupe');
    assert.equal(fr.tn('{count} group', '{count} groups', 2), '2 groupes');
    assert.equal(en.tn('{count} group', '{count} groups', 0), '0 groups');
    assert.equal(en.tn('{count} group', '{count} groups', 1), '1 group');
    const plural = catalogs['zh-CN'].messages['{count} groups'];
    assert.equal(zh.tn('{count} group', '{count} groups', 1), plural.replace('{count}', '1'));
    assert.equal(zh.tn('{count} group', '{count} groups', 2), plural.replace('{count}', '2'));
});

test('number formatting follows the selected interface language', () => {
    assert.equal(browser({saved: 'fr', languages: ['en-US']}).context.FerrousI18n.number(1234.5), (1234.5).toLocaleString('fr'));
    assert.equal(browser({saved: 'zh-CN', languages: ['en-US']}).context.FerrousI18n.number(1234.5), (1234.5).toLocaleString('zh-CN'));
});

test('an English interface formats like the browser default, whatever English the browser lists', () => {
    const cases = [
        // English UI: never a regional English pick, which would hand a pt-BR or de-DE browser
        // that lists en-US as a fallback a 12-hour clock and en-US separators.
        [{saved: 'en', languages: ['pt-BR', 'pt', 'en-US', 'en']}, undefined],
        [{languages: ['de-DE', 'de', 'en-US', 'en']}, undefined],
        [{saved: 'en', languages: ['en-GB', 'en']}, undefined],
        [{languages: ['en-US']}, undefined],
        // Any other language keeps the browser's region for it, or the bare tag.
        [{languages: ['fr-CA', 'en']}, 'fr-CA'],
        [{saved: 'fr', languages: ['de-CH', 'fr-CH']}, 'fr-CH'],
        [{saved: 'fr', languages: ['pt-BR']}, 'fr'],
        [{saved: 'zh-CN', languages: ['zh-SG', 'en']}, 'zh-SG'],
        [{saved: 'zh-CN', languages: ['zh-TW', 'en']}, 'zh-CN'],
    ];
    for (const [options, expected] of cases) {
        assert.equal(browser(options).context.FerrousI18n.formatLocale(), expected, JSON.stringify(options));
    }
    const br = browser({saved: 'en', languages: ['pt-BR', 'pt', 'en-US', 'en']}).context.FerrousI18n;
    const when = Date.UTC(2026, 10, 8, 14, 30);
    assert.equal(br.date(when, {timeZone: 'UTC'}), new Date(when).toLocaleString(undefined, {timeZone: 'UTC'}));
    assert.equal(br.number(1234567), (1234567).toLocaleString(undefined));
});

test('the language is read once per page load, and other tabs reload on a switch', () => {
    const b = browser({saved: 'fr'});
    assert.equal(b.context.t('Settings'), 'Paramètres');
    // Another tab stores English: this page keeps one language until it reloads.
    b.storage.set('ferrous_locale', 'en');
    assert.equal(b.context.t('Settings'), 'Paramètres');
    assert.equal(b.context.FerrousI18n.locale(), 'fr');
    b.windowListeners.storage({key: 'theme'});
    assert.equal(b.reloads(), 0);
    b.windowListeners.storage({key: 'ferrous_locale'});
    assert.equal(b.reloads(), 1);
});

test('a domain rule added from the Query Log stores its comment in English', async () => {
    for (const saved of Object.keys(catalogs)) {
        const {context} = browser({saved});
        const posted = [];
        context.API_BASE = '/api';
        context.confirm = () => true;
        context.showToast = () => {};
        context.fetch = async (url, init) => { posted.push(JSON.parse(init.body)); return {ok: true, status: 200}; };
        vm.runInContext(fs.readFileSync(path.join(assets, 'queries.js'), 'utf8'), context);
        const page = vm.runInContext('app()', context);
        page.groupLabel = () => 'Default';
        await page.handleDomainAction({domain: 'ads.example.', blocked: false, group_id: 1});
        await page.handleDomainAction({domain: 'ok.example.', blocked: true, group_id: 1});
        assert.deepEqual(posted.map(body => body.comment),
            ['Added from Query Log (Block)', 'Added from Query Log (Allow)'], saved);
    }
});

test('page titles are localized without putting translated HTML into the DOM', () => {
    const b = browser({saved: 'fr'});
    b.listeners.DOMContentLoaded();
    assert.equal(b.context.document.title, 'Ferrous DNS - Connexion');
});

test('every catalog entry keeps its placeholders, edges and plain text', () => {
    const placeholders = value => [...value.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map(m => m[1]).sort();
    const edges = value => [/^\s*/.exec(value)[0], /\s*$/.exec(value)[0]];
    for (const [tag, {messages}] of Object.entries(catalogs)) {
        for (const [source, translated] of Object.entries(messages)) {
            assert.ok(translated.length > 0, `${tag}: ${source}`);
            assert.deepEqual(placeholders(translated), placeholders(source), `${tag}: ${source}`);
            assert.deepEqual(edges(translated), edges(source), `${tag}: ${source}`);
            assert.doesNotMatch(translated, /<\/?[a-z][^>]*>/i, `${tag}: ${source}`);
        }
    }
});

function decodeHtml(value) {
    return value.replace(/&quot;/g, '"').replace(/&#x27;|&#39;|&apos;/g, "'")
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

const pageSources = fs.readdirSync(assets).filter(f => /\.(html|js)$/.test(f) && f !== 'i18n.js')
    .map(file => [file, decodeHtml(fs.readFileSync(path.join(assets, file), 'utf8'))]);

function literalLookups() {
    const literal = String.raw`("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`;
    const lookup = new RegExp(String.raw`\bt\(\s*` + literal, 'g');
    const plural = new RegExp(String.raw`\btn\(\s*` + literal + String.raw`\s*,\s*` + literal, 'g');
    const found = [];
    for (const [file, source] of pageSources) {
        for (const match of source.matchAll(lookup)) found.push([file, vm.runInNewContext(match[1])]);
        for (const match of source.matchAll(plural)) {
            found.push([file, vm.runInNewContext(match[1])], [file, vm.runInNewContext(match[2])]);
        }
    }
    return found;
}

test('every literal translation lookup in admin HTML and JavaScript has an entry in every catalog', () => {
    const lookups = literalLookups();
    for (const [tag, {messages}] of Object.entries(catalogs)) {
        for (const [file, key] of lookups) assert.ok(Object.hasOwn(messages, key), `${tag} ${file}: ${key}`);
    }
    assert.ok(lookups.length > 1500, `Only checked ${lookups.length} lookups`);
});

test('every catalog translates the same keys', () => {
    // Keys reach t() from literals and from server values (categories, rule kinds, messages),
    // so one catalog's key set is the reference for the others.
    const [first, ...rest] = Object.entries(catalogs);
    for (const [tag, {messages}] of rest) {
        assert.deepEqual(Object.keys(messages).sort(), Object.keys(first[1].messages).sort(), `${tag} vs ${first[0]}`);
    }
});

test('all admin pages load the catalogs before the runtime and the runtime before page code', () => {
    for (const file of fs.readdirSync(assets).filter(f => f.endsWith('.html') && !['api-docs.html', 'index.html'].includes(f))) {
        const source = fs.readFileSync(path.join(assets, file), 'utf8');
        const catalogsAt = source.indexOf('<script src="/static/i18n/catalogs.js"></script>');
        const runtimeAt = source.indexOf('<script src="/static/i18n.js"></script>');
        assert.ok(catalogsAt > 0, file);
        assert.ok(catalogsAt < runtimeAt, file);
        assert.ok(runtimeAt < source.indexOf('/static/shared.js'), file);
    }
    const routes = fs.readFileSync(path.join(root, 'crates/cli/src/server/web.rs'), 'utf8');
    assert.match(routes, /"\/static\/i18n\.js" => \("i18n\.js", JS\)/);
    assert.match(routes, /"\/static\/i18n\/catalogs\.js"/);
});

test('login and Settings → Appearance list the registered languages; no other page offers the control', () => {
    const withControl = ['login.html', 'settings.html'];
    for (const file of fs.readdirSync(assets).filter(f => f.endsWith('.html'))) {
        const source = fs.readFileSync(path.join(assets, file), 'utf8');
        if (withControl.includes(file)) {
            assert.match(source, /x-for="language in FerrousI18n\.languages\(\)"/, file);
            assert.match(source, /FerrousI18n\.setLocale\(/, file);
            assert.doesNotMatch(source, /<option value="(en|fr|zh-CN)"/, file);
        } else {
            assert.doesNotMatch(source, /FerrousI18n\.setLocale/, file);
        }
    }
    // Settings keeps it next to Theme, in the Appearance tab, not in the sidebar.
    const settings = fs.readFileSync(path.join(assets, 'settings.html'), 'utf8');
    const appearance = settings.indexOf('<!-- APPEARANCE TAB -->');
    assert.ok(appearance > settings.indexOf('</aside>'));
    assert.ok(settings.indexOf('FerrousI18n.setLocale') > appearance);
    assert.ok(settings.indexOf('FerrousI18n.setLocale') < settings.indexOf('<!-- API TAB -->'));
});

test('switching language leaves DNS, security and filtering form payloads unchanged', () => {
    const cases = {
        'settings.js': ['config', 'settings', 'newUser'],
        'block-services.js': ['customForm', 'slotForm'],
        'dns-filter.js': ['form', 'mForm', 'rgForm'],
        'doh-ids.js': ['form', 'allowUnregisteredIds'],
    };
    for (const [file, fields] of Object.entries(cases)) {
        const state = language => {
            const {context} = browser({saved: language});
            vm.runInContext(fs.readFileSync(path.join(assets, file), 'utf8'), context);
            const app = vm.runInContext('app()', context);
            return JSON.stringify(Object.fromEntries(fields.map(field => [field, app[field]])));
        };
        for (const tag of Object.keys(catalogs)) assert.equal(state(tag), state('en'), `${file} ${tag}`);
    }
});

test('pool strategy and health machine values remain available for styles and logic', () => {
    const {context} = browser({saved: 'fr'});
    vm.runInContext(fs.readFileSync(path.join(assets, 'shared.js'), 'utf8'), context);
    const strategy = vm.runInContext("groupUpstreamsByPool([{pool_name:'demo', servers:[]}])[0].strategy", context);
    assert.equal(strategy, 'Parallel');
    assert.equal(context.t(strategy), 'Parallèle');
    assert.equal(context.upstreamStatusColor('Healthy'), 'var(--color-success)');
});

test('an unknown blocked source still displays a blocked label in every language', () => {
    for (const {tag} of browser().context.FerrousI18n.languages()) {
        const {context} = browser({saved: tag});
        vm.runInContext(fs.readFileSync(path.join(assets, 'queries.js'), 'utf8'), context);
        const label = vm.runInContext("app().formatSource({blocked:true,block_source:'future-kind'})", context);
        assert.equal(label, tag === 'en' ? 'Blocked' : catalogs[tag].messages.Blocked, tag);
    }
});
