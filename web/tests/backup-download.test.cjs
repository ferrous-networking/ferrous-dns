const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { createContext, Script } = require('node:vm');

const settings = new Script(
    readFileSync(join(__dirname, '../static/settings.js'), 'utf8'),
    { filename: 'settings.js' }
);
const fallbackName = 'ferrous-backup-2026-11-29.json';
const cases = [
    ['uses the quoted server filename', 'attachment; filename="Backup from server.json"', 'Backup from server.json'],
    ['uses the unquoted server filename', 'attachment; filename=server-backup.json', 'server-backup.json'],
    ['uses the fallback when the header is absent', null, fallbackName],
    ['uses the fallback when the filename is missing', 'attachment', fallbackName],
    ['uses the fallback when the filename is empty', 'attachment; filename=""', fallbackName],
    ['uses the fallback when the filename is malformed', 'attachment; filename="unfinished.json', fallbackName],
];

for (const [description, disposition, expectedName] of cases) {
    test(description, async () => {
        const downloads = [];
        const alerts = [];
        const response = new Response('{"version":1}');
        if (disposition !== null) {
            response.headers.set('Content-Disposition', disposition);
        }

        const context = createContext({
            API_BASE: '/ferrous/api/v1',
            async apiFetch(path) {
                assert.equal(path, '/ferrous/api/v1/config/export');
                return response;
            },
            Date: class extends Date {
                constructor() {
                    super('2026-11-29T12:00:00Z');
                }
            },
            document: {
                createElement(tag) {
                    assert.equal(tag, 'a');
                    return { click() { downloads.push(this.download); } };
                },
            },
            URL,
            // An English page: i18n.js hands back the source text.
            t: message => message,
        });
        settings.runInContext(context);
        const app = context.app();
        app.showAlert = (type, message) => alerts.push({ type, message });

        await app.exportConfig();

        assert.deepEqual(downloads, [expectedName]);
        assert.deepEqual(alerts, [{ type: 'success', message: 'Backup downloaded successfully' }]);
    });
}
