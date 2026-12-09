const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { createContext, Script } = require('node:vm');

const source = new Script(
    readFileSync(join(__dirname, '../static/block-services.js'), 'utf8'),
    { filename: 'block-services.js' }
);
const html = readFileSync(join(__dirname, '../static/block-services.html'), 'utf8');

function loadApp() {
    const context = createContext({ console });
    source.runInContext(context);
    return context.app();
}

test('busy helpers return a boolean for engines and services with no in-flight toggle', () => {
    const app = loadApp();
    assert.equal(app.ssBusy('google'), false);
    assert.equal(app.serviceBusy(42), false);
    assert.equal(typeof app.ssBusy('google'), 'boolean');
    assert.equal(typeof app.serviceBusy(42), 'boolean');
});

test('busy helpers track the in-flight toggle and clear again', async () => {
    const context = createContext({ console, API_BASE: '/ferrous/api/v1', scheduleLucide: () => {}, fetch: async () => ({ ok: true, json: async () => ({ engine: 'google', enabled: true, youtube_mode: 'strict' }) }) });
    source.runInContext(context);
    const app = context.app();
    app.selectedGroupId = 1;
    app.$nextTick = (fn) => fn();
    const pending = app.toggleSafeSearch('google');
    assert.equal(app.ssBusy('google'), true);
    await pending;
    assert.equal(app.ssBusy('google'), false);
});

// Alpine 3 coerces an undefined binding to "" when the expression contains a
// dot, and "" sets boolean attributes such as disabled. Object-index bindings
// like ssToggling[engine.id] are undefined until the first toggle, which made
// every switch render disabled. The bindings must call a boolean helper.
test('switch disabled bindings use boolean helpers, never raw object indexing', () => {
    assert.match(html, /:disabled="serviceBusy\(svc\.id\)"/);
    assert.match(html, /:disabled="ssBusy\(engine\.id\)"/);
    assert.doesNotMatch(html, /:disabled="toggling\[svc\.id\]"/);
    assert.doesNotMatch(html, /:disabled="ssToggling\[engine\.id\]"/);
});