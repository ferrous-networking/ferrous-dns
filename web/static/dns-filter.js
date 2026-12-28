    function app() {
        return {
            theme: 'light',
            queryRate: {queries: 0, rate: '0 q/s'},
            activeTab: 'blocklist',

            // --- BLOCKLIST ---
            sources: [],
            groups: [],
            loading: false,
            editingSource: null,
            form: {
                name: '',
                url: '',
                group_ids: [1],
                comment: '',
                enabled: true
            },
            formError: '',
            syncingId: null,
            syncMessage: '',
            syncError: '',

            // --- ALLOWLIST ---
            wSources: [],
            wLoading: false,
            wEditingSource: null,
            wForm: {
                name: '',
                url: '',
                group_ids: [1],
                comment: '',
                enabled: true
            },
            wFormError: '',

            // --- MANAGED DOMAINS ---
            mSources: [],
            mTotal: 0,
            mPage: 1,
            mPageSize: 25,
            mSearch: '',
            mLoading: false,
            _mCtrl: null,
            mEditingDomain: null,
            mForm: {
                name: '',
                domain: '',
                action: 'deny',
                group_id: 1,
                comment: '',
                enabled: true,
                record_type: '',
                block_mode: 'nxdomain'
            },
            mFormError: '',
            mSaving: false,
            // Bulk mode: one domain per line, added by POST /managed-domains/bulk.
            mBulk: false,
            mBulkText: '',
            mBulkReport: null,
            // The backend's MAX_BULK_MANAGED_DOMAINS.
            mBulkMax: 10000,
            // DNS record types the Managed Domains form offers; '' means type-agnostic.
            recordTypes: ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'PTR', 'NS', 'SOA', 'SRV', 'HTTPS', 'SVCB', 'CAA', 'TLSA', 'DNSKEY', 'DS', 'NAPTR', 'SSHFP', 'DNAME'],

            // --- REGEX FILTERS ---
            rgFilters: [],
            rgLoading: false,
            rgEditingFilter: null,
            rgForm: {
                name: '',
                pattern: '',
                action: 'deny',
                group_id: 1,
                comment: '',
                enabled: true
            },
            rgFormError: '',

            // --- TEST ---
            testForm: {
                domain: '',
                group_id: 1
            },
            testResult: null,
            testLoading: false,
            testError: '',

            // --- BACKTEST (what-if simulator) ---
            btForm: {
                action: 'deny',
                group_id: 1,
                window_hours: 24,
                limit: 20000,
                list: '',
                regexes: ''
            },
            btResult: null,
            btLoading: false,
            btError: '',

            async init() {
                this.theme = localStorage.getItem('theme') || 'light';
                document.documentElement.classList.toggle('dark', this.theme === 'dark');
                await checkAuth();
                startRatePolling(rate => { this.queryRate = rate; });
                await Promise.all([this.loadSources(), this.loadWhitelistSources(), this.loadGroups(), this.loadManagedDomains(), this.loadRegexFilters()]);
                const defGroup = this.defaultGroupId();
                this.testForm.group_id = defGroup;
                this.btForm.group_id = defGroup;
                // The Query Log's "Open in DNS Filter" links here as #test=<domain>&group=<id>.
                const linked = new URLSearchParams(location.hash.slice(1));
                if (linked.has('test')) {
                    this.testForm.domain = linked.get('test');
                    if (linked.has('group')) this.testForm.group_id = linked.get('group');
                    this.switchTab('test');
                    this.runTest();
                }
                await this.$nextTick();
                scheduleLucide(0);
            },

            switchTab(tab) {
                this.activeTab = tab;
                this.$nextTick(() => scheduleLucide());
            },

            async loadSources() {
                this.loading = true;
                try {
                    const res = await fetch(`${API_BASE}/blocklist-sources`);
                    if (res.ok) {
                        this.sources = await res.json();
                        await this.$nextTick();
                        scheduleLucide(0);
                    }
                } catch (e) {
                    console.error('Failed to load blocklist sources:', e);
                } finally {
                    this.loading = false;
                }
            },

            async loadGroups() {
                try {
                    const res = await fetch(`${API_BASE}/groups`);
                    if (res.ok) {
                        this.groups = await res.json();
                    }
                } catch (e) {
                    console.error('Failed to load groups:', e);
                }
            },

            async syncSource(source) {
                if (this.syncingId !== null) return;
                this.syncMessage = '';
                this.syncError = '';
                this.syncingId = source.id;
                try {
                    const res = await fetch(`${API_BASE}/blocklist-sources/${source.id}/sync`, {method: 'POST'});
                    if (res.status === 202) {
                        this.syncMessage = t("Refreshing \"{0}\". Rebuilding the index re-downloads every enabled list, so this can take a minute; Last Sync updates when it finishes.", {0: source.name});
                        this.pollForSync(source.id, source.last_synced_at);
                    } else if (res.status === 409) {
                        this.syncMessage = t("A sync is already running.");
                    } else {
                        const errorText = await res.text();
                        this.syncError = errorText || t("Failed to start sync (HTTP {0})", {0: res.status});
                    }
                } catch (e) {
                    console.error('Error starting blocklist sync:', e);
                    this.syncError = t("Network error: ") + e.message;
                } finally {
                    this.syncingId = null;
                }
            },

            // The sync answers 202 before the rebuild finishes, so poll until the
            // row's stamp moves rather than leaving a stale Last Sync on screen.
            async pollForSync(id, previous) {
                for (let attempt = 0; attempt < 20; attempt++) {
                    await new Promise(resolve => setTimeout(resolve, 3000));
                    await this.loadSources();
                    const current = this.sources.find(s => s.id === id);
                    if (current && current.last_synced_at !== previous) return;
                }
            },

            defaultGroupId() {
                const def = this.groups.find(g => g.is_default);
                return def ? def.id : (this.groups.length > 0 ? this.groups[0].id : 1);
            },

            groupName(gid) {
                const g = this.groups.find(g => g.id === gid);
                return g ? g.name : '?';
            },

            formatSyncDate(value) {
                return value ? new Date(value).toLocaleString(FerrousI18n.formatLocale()) : '—';
            },

            async toggleGroup(source, groupId, add) {
                const newIds = add
                    ? [...source.group_ids, groupId]
                    : source.group_ids.filter(id => id !== groupId);
                try {
                    const res = await fetch(`${API_BASE}/blocklist-sources/${source.id}`, {
                        method: 'PUT',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({group_ids: newIds})
                    });
                    if (res.ok) {
                        source.group_ids = newIds;
                    } else {
                        const errorText = await res.text();
                        showToast(t("Failed to update groups: ") + errorText, 'error');
                        await this.loadSources();
                    }
                } catch (e) {
                    console.error('Error updating groups:', e);
                    await this.loadSources();
                }
            },

            editSource(source) {
                this.editingSource = source;
                this.form = {
                    name: source.name,
                    url: source.url || '',
                    group_ids: [...(source.group_ids || [])],
                    comment: source.comment || '',
                    enabled: source.enabled
                };
                this.formError = '';
                this.$nextTick(() => scheduleLucide());
            },

            cancelForm() {
                this.editingSource = null;
                this.formError = '';
                this.form = {
                    name: '',
                    url: '',
                    group_ids: [this.defaultGroupId()],
                    comment: '',
                    enabled: true
                };
            },

            async saveSource() {
                this.formError = '';

                const payload = {
                    name: this.form.name.trim(),
                    url: this.form.url.trim() || null,
                    group_ids: this.form.group_ids,
                    comment: this.form.comment.trim() || null,
                    enabled: this.form.enabled
                };

                try {
                    let res;
                    if (this.editingSource) {
                        res = await fetch(`${API_BASE}/blocklist-sources/${this.editingSource.id}`, {
                            method: 'PUT',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(payload)
                        });
                    } else {
                        res = await fetch(`${API_BASE}/blocklist-sources`, {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(payload)
                        });
                    }

                    if (res.ok) {
                        await this.loadSources();
                        this.cancelForm(); 
                    } else {
                        const errorText = await res.text();
                        this.formError = errorText || t("Failed to save blocklist source");
                    }
                } catch (e) {
                    console.error('Error saving source:', e);
                    this.formError = t("Network error: ") + e.message;
                }
            },

            async toggleStatus(source) {
                try {
                    const res = await fetch(`${API_BASE}/blocklist-sources/${source.id}`, {
                        method: 'PUT',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({enabled: !source.enabled})
                    });
                    if (res.ok) {
                        source.enabled = !source.enabled;
                    } else {
                        showToast(t("Failed to toggle status"), 'error');
                    }
                } catch (e) {
                    console.error('Error toggling status:', e);
                }
            },


            async deleteSource(source) {
                if (!confirm(t("Delete blocklist source \"{0}\"? This cannot be undone.", {0: source.name}))) {
                    return;
                }

                try {
                    const res = await fetch(`${API_BASE}/blocklist-sources/${source.id}`, {
                        method: 'DELETE'
                    });
                    if (res.ok) {
                        await this.loadSources();
                    } else {
                        const errorText = await res.text();
                        showToast(t("Failed to delete: ") + errorText, 'error');
                    }
                } catch (e) {
                    console.error('Error deleting source:', e);
                    showToast(t("Network error: ") + e.message, 'error');
                }
            },

            // ===================== ALLOWLIST =====================

            async loadWhitelistSources() {
                this.wLoading = true;
                try {
                    const res = await fetch(`${API_BASE}/whitelist-sources`);
                    if (res.ok) {
                        this.wSources = await res.json();
                        await this.$nextTick();
                        scheduleLucide(0);
                    }
                } catch (e) {
                    console.error('Failed to load whitelist sources:', e);
                } finally {
                    this.wLoading = false;
                }
            },

            async wToggleGroup(source, groupId, add) {
                const newIds = add
                    ? [...source.group_ids, groupId]
                    : source.group_ids.filter(id => id !== groupId);
                try {
                    const res = await fetch(`${API_BASE}/whitelist-sources/${source.id}`, {
                        method: 'PUT',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({group_ids: newIds})
                    });
                    if (res.ok) {
                        source.group_ids = newIds;
                    } else {
                        const errorText = await res.text();
                        showToast(t("Failed to update groups: ") + errorText, 'error');
                        await this.loadWhitelistSources();
                    }
                } catch (e) {
                    console.error('Error updating allowlist groups:', e);
                    await this.loadWhitelistSources();
                }
            },

            wEditSource(source) {
                this.wEditingSource = source;
                this.wForm = {
                    name: source.name,
                    url: source.url || '',
                    group_ids: [...(source.group_ids || [])],
                    comment: source.comment || '',
                    enabled: source.enabled
                };
                this.wFormError = '';
                this.$nextTick(() => scheduleLucide());
            },

            wCancelForm() {
                this.wEditingSource = null;
                this.wFormError = '';
                this.wForm = {
                    name: '',
                    url: '',
                    group_ids: [this.defaultGroupId()],
                    comment: '',
                    enabled: true
                };
            },

            async wSaveSource() {
                this.wFormError = '';

                const payload = {
                    name: this.wForm.name.trim(),
                    url: this.wForm.url.trim() || null,
                    group_ids: this.wForm.group_ids,
                    comment: this.wForm.comment.trim() || null,
                    enabled: this.wForm.enabled
                };

                try {
                    let res;
                    if (this.wEditingSource) {
                        res = await fetch(`${API_BASE}/whitelist-sources/${this.wEditingSource.id}`, {
                            method: 'PUT',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(payload)
                        });
                    } else {
                        res = await fetch(`${API_BASE}/whitelist-sources`, {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(payload)
                        });
                    }

                    if (res.ok) {
                        await this.loadWhitelistSources();
                        this.wCancelForm();
                    } else {
                        const errorText = await res.text();
                        this.wFormError = errorText || t("Failed to save allowlist source");
                    }
                } catch (e) {
                    console.error('Error saving allowlist source:', e);
                    this.wFormError = t("Network error: ") + e.message;
                }
            },

            async wToggleStatus(source) {
                try {
                    const res = await fetch(`${API_BASE}/whitelist-sources/${source.id}`, {
                        method: 'PUT',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({enabled: !source.enabled})
                    });
                    if (res.ok) {
                        source.enabled = !source.enabled;
                    } else {
                        showToast(t("Failed to toggle status"), 'error');
                    }
                } catch (e) {
                    console.error('Error toggling allowlist status:', e);
                }
            },


            async wDeleteSource(source) {
                if (!confirm(t("Delete allowlist source \"{0}\"? This cannot be undone.", {0: source.name}))) {
                    return;
                }

                try {
                    const res = await fetch(`${API_BASE}/whitelist-sources/${source.id}`, {
                        method: 'DELETE'
                    });
                    if (res.ok) {
                        await this.loadWhitelistSources();
                    } else {
                        const errorText = await res.text();
                        showToast(t("Failed to delete: ") + errorText, 'error');
                    }
                } catch (e) {
                    console.error('Error deleting allowlist source:', e);
                    showToast(t("Network error: ") + e.message, 'error');
                }
            },

            // ===================== MANAGED DOMAINS =====================

            async loadManagedDomains() {
                this._mCtrl?.abort();
                const ctrl = new AbortController();
                this._mCtrl = ctrl;
                this.mLoading = true;
                try {
                    const offset = (this.mPage - 1) * this.mPageSize;
                    const search = this.mSearch.trim();
                    const searchParam = search ? `&search=${encodeURIComponent(search)}` : '';
                    const res = await fetch(
                        `${API_BASE}/managed-domains?limit=${this.mPageSize}&offset=${offset}${searchParam}`,
                        {signal: ctrl.signal}
                    );
                    if (res.ok) {
                        const result = await res.json();
                        // Deleting the only row of the last page leaves it empty: go to the last page with rows.
                        if (result.data.length === 0 && result.total > 0 && this.mPage > 1) {
                            this.mPage = Math.ceil(result.total / this.mPageSize);
                            return this.loadManagedDomains();
                        }
                        this.mSources = result.data;
                        this.mTotal = result.total;
                        await this.$nextTick();
                        scheduleLucide(0);
                    }
                } catch (e) {
                    if (e.name !== 'AbortError') console.error('Failed to load managed domains:', e);
                } finally {
                    if (this._mCtrl === ctrl) this.mLoading = false;
                }
            },

            get mHasMore() {
                return this.mPage * this.mPageSize < this.mTotal;
            },

            // Rules of one name and group are one rule: the table shows one
            // row per name, with every domain it owns.
            get mGroups() {
                const out = [];
                const byKey = new Map();
                for (const domain of this.mSources) {
                    const key = `${domain.name}\u0000${domain.group_id}`;
                    let group = byKey.get(key);
                    if (!group) {
                        group = {
                            name: domain.name,
                            group_id: domain.group_id,
                            rules: [],
                            domains: [],
                            first: domain,
                            enabled: domain.enabled,
                            action: domain.action,
                            record_type: domain.record_type,
                            block_mode: domain.block_mode,
                            comment: domain.comment,
                            service_id: domain.service_id,
                            expires_at: domain.expires_at
                        };
                        byKey.set(key, group);
                        out.push(group);
                    }
                    group.rules.push(domain);
                    group.domains.push(domain.domain);
                }
                return out;
            },

            async mChangePage(delta) {
                const next = this.mPage + delta;
                if (next < 1) return;
                if (delta > 0 && !this.mHasMore) return;
                this.mPage = next;
                await this.loadManagedDomains();
            },

            mEditGroup(group) {
                this.mBulk = false;
                this.mBulkReport = null;
                this.mEditingDomain = group;
                this.mForm = {
                    name: group.name,
                    domain: '',
                    action: group.first.action,
                    group_id: group.group_id,
                    comment: group.first.comment || '',
                    enabled: group.first.enabled,
                    record_type: group.first.record_type || '',
                    block_mode: group.first.block_mode || 'nxdomain'
                };
                this.mBulkText = group.rules.map(r => r.domain).join('\n');
                this.mFormError = '';
                this.$nextTick(() => scheduleLucide());
            },

            mCancelForm() {
                this.mEditingDomain = null;
                this.mFormError = '';
                this.mBulkText = '';
                this.mBulkReport = null;
                this.mForm = {
                    name: '',
                    domain: '',
                    action: 'deny',
                    group_id: this.defaultGroupId(),
                    comment: '',
                    enabled: true,
                    record_type: '',
                    block_mode: 'nxdomain'
                };
            },

            async mSaveDomain() {
                this.mFormError = '';

                const payload = {
                    name: this.mForm.name.trim(),
                    domain: this.mForm.domain.trim().toLowerCase(),
                    action: this.mForm.action,
                    group_id: parseInt(this.mForm.group_id),
                    comment: this.mForm.comment.trim() || null,
                    enabled: this.mForm.enabled,
                    record_type: this.mForm.record_type || null,
                    block_mode: this.mForm.record_type && this.mForm.action === 'deny' ? this.mForm.block_mode : null
                };

                try {
                    const res = await fetch(`${API_BASE}/managed-domains`, {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify(payload)
                    });

                    if (res.ok) {
                        await this.loadManagedDomains();
                        this.mCancelForm();
                    } else {
                        const errorText = await res.text();
                        this.mFormError = errorText || t("Failed to save managed domain");
                    }
                } catch (e) {
                    console.error('Error saving managed domain:', e);
                    this.mFormError = t("Network error: ") + e.message;
                }
            },

            // Saving a named rule diffs its domain set: kept domains take the
            // form's shared fields, added ones join under the name, removed
            // ones are deleted.
            async mSaveGroup() {
                this.mFormError = '';
                const entries = this.mBulkParse();
                if (!entries.length) {
                    this.mFormError = t("Add at least one domain");
                    return;
                }
                const invalid = entries.filter(e => e.error);
                if (invalid.length) {
                    this.mFormError = t("Some domains are invalid") + ': ' + invalid[0].error;
                    return;
                }
                const name = this.mForm.name.trim();
                if (!name) {
                    this.mFormError = t("Add a name for the rule");
                    return;
                }

                const group = this.mEditingDomain;
                const payload = {
                    name,
                    action: this.mForm.action,
                    group_id: parseInt(this.mForm.group_id),
                    comment: this.mForm.comment.trim() || null,
                    enabled: this.mForm.enabled,
                    record_type: this.mForm.record_type || null,
                    block_mode: this.mForm.record_type && this.mForm.action === 'deny' ? this.mForm.block_mode : null
                };
                const domains = entries.map(e => e.text.toLowerCase());
                const existing = new Map(group.rules.map(r => [r.domain, r]));
                const kept = domains.filter(d => existing.has(d));
                const added = domains.filter(d => !existing.has(d));
                const removed = group.rules.filter(r => !domains.includes(r.domain));

                this.mSaving = true;
                try {
                    for (const domain of kept) {
                        const res = await fetch(`${API_BASE}/managed-domains/${existing.get(domain).id}`, {
                            method: 'PUT',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(payload)
                        });
                        if (!res.ok) {
                            this.mFormError = (await res.text()) || t("Failed to save managed domain");
                            return;
                        }
                    }
                    for (const rule of removed) {
                        const res = await fetch(`${API_BASE}/managed-domains/${rule.id}`, {method: 'DELETE'});
                        if (!res.ok) {
                            this.mFormError = (await res.text()) || t("Failed to delete: ");
                            return;
                        }
                    }
                    if (added.length) {
                        const res = await fetch(`${API_BASE}/managed-domains/bulk`, {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({...payload, domains: added})
                        });
                        if (!res.ok) {
                            const body = await res.json().catch(() => null);
                            this.mFormError = body?.error || t("Failed to add domains");
                            return;
                        }
                        const {results} = await res.json();
                        const failed = results.filter(r => r.status !== 'added' && r.status !== 'existing');
                        if (failed.length) {
                            this.mFormError = failed[0].error || t("Failed to add domains");
                            return;
                        }
                    }
                    await this.loadManagedDomains();
                    this.mCancelForm();
                } catch (e) {
                    console.error('Error saving managed domain:', e);
                    this.mFormError = t("Network error: ") + e.message;
                } finally {
                    this.mSaving = false;
                }
            },

            mSetBulk(on) {
                this.mBulk = on;
                this.mFormError = '';
                this.mBulkReport = null;
            },

            // Mirrors ManagedDomain::validate_domain and, as a bulk rule is named after its domain,
            // validate_name (crates/domain/src/entities/managed_domain.rs). Flag only what the backend
            // rejects too: it validates every entry again and reports each one.
            mDomainError(domain) {
                if (!domain) return t("Domain cannot be empty");
                if (domain.length > 253) return t("Domain cannot exceed 253 characters");
                if (domain.includes('*') && !domain.startsWith('*.')) {
                    return t("Wildcard must be a prefix: use '*.example.com' format");
                }
                const check = domain.startsWith('*.') ? domain.slice(2) : domain;
                if (!check || check.startsWith('.') || check.includes('..')) return t("Domain cannot contain an empty label");
                if (!/^[A-Za-z0-9._-]+$/.test(check)) return t("Domain contains invalid characters");
                if (domain.length > 200) return t("Managed domain name cannot exceed 200 characters");
                return '';
            },

            // The pasted lines that hold a domain, with their line number and what is wrong with them.
            mBulkParse() {
                const entries = [];
                this.mBulkText.split('\n').forEach((raw, i) => {
                    const text = raw.split('#')[0].trim();
                    if (text) entries.push({line: i + 1, text, error: this.mDomainError(text.toLowerCase())});
                });
                return entries;
            },

            mBulkSummary() {
                const entries = this.mBulkParse();
                if (!entries.length) return '';
                const count = tn('{count} domain', '{count} domains', entries.length);
                if (entries.length > this.mBulkMax) return t("{domains}: at most {max} per add", {domains: count, max: this.mBulkMax});
                const invalid = entries.filter(e => e.error);
                if (!invalid.length) return count;
                const lines = invalid.slice(0, 5).map(e => e.line).join(', ') + (invalid.length > 5 ? ', …' : '');
                return `${count} · ${tn('{count} invalid (line {lines})', '{count} invalid (lines {lines})', invalid.length).replace('{lines}', () => lines)}`;
            },

            mBulkHasProblem() {
                const entries = this.mBulkParse();
                return entries.length > this.mBulkMax || entries.some(e => e.error);
            },

            mBulkButtonLabel() {
                const n = this.mBulkParse().length;
                return n ? tn('Add {count} Domain', 'Add {count} Domains', n) : t("Add Domains");
            },

            async mSaveBulk() {
                this.mFormError = '';
                this.mBulkReport = null;
                const name = this.mForm.name.trim();
                if (!name) {
                    this.mFormError = t("Add a name for the rule");
                    return;
                }
                const entries = this.mBulkParse();
                if (!entries.length) {
                    this.mFormError = t("Add at least one domain");
                    return;
                }
                if (entries.length > this.mBulkMax) {
                    this.mFormError = t("At most {max} domains per add", {max: this.mBulkMax});
                    return;
                }

                this.mSaving = true;
                try {
                    const res = await fetch(`${API_BASE}/managed-domains/bulk`, {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({
                            domains: entries.map(e => e.text),
                            action: this.mForm.action,
                            group_id: parseInt(this.mForm.group_id),
                            comment: this.mForm.comment.trim() || null,
                            enabled: this.mForm.enabled,
                            name,
                            record_type: this.mForm.record_type || null,
                            block_mode: this.mForm.record_type && this.mForm.action === 'deny' ? this.mForm.block_mode : null
                        })
                    });
                    if (!res.ok) {
                        const body = await res.json().catch(() => null);
                        this.mFormError = body?.error || t("Failed to add domains");
                        return;
                    }

                    const {results} = await res.json();
                    let added = 0, present = 0, invalid = 0, clashes = 0;
                    const failed = [];
                    results.forEach((result, i) => {
                        if (result.status === 'added') {
                            added++;
                        } else if (result.status === 'existing' && !result.error) {
                            present++;
                        } else {
                            if (result.status === 'invalid') invalid++; else clashes++;
                            failed.push({
                                text: entries[i].text,
                                reason: result.error.replace(/^Invalid managed domain: /, ''),
                                invalid: result.status === 'invalid'
                            });
                        }
                    });
                    const parts = [added ? t("Added {count}", {count: added}) : t("Nothing added")];
                    if (present) parts.push(t("{count} already present", {count: present}));
                    if (invalid) parts.push(t("{count} invalid", {count: invalid}));
                    if (clashes) parts.push(t("{count} name taken", {count: clashes}));
                    this.mBulkReport = {summary: parts.join(' · '), failed};
                    // What is left to fix: a name clash does not go away by editing the line.
                    this.mBulkText = failed.filter(f => f.invalid).map(f => f.text).join('\n');
                    if (added) {
                        showToast(tn('Added {count} domain', 'Added {count} domains', added), 'success');
                        await this.loadManagedDomains();
                    }
                } catch (e) {
                    console.error('Error adding managed domains:', e);
                    this.mFormError = t("Network error: ") + e.message;
                } finally {
                    this.mSaving = false;
                }
            },

            async mToggleGroup(group) {
                const target = !group.first.enabled;
                try {
                    const results = await Promise.all(group.rules.map(rule =>
                        fetch(`${API_BASE}/managed-domains/${rule.id}`, {
                            method: 'PUT',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({enabled: target})
                        })
                    ));
                    if (results.every(r => r.ok)) {
                        group.rules.forEach(rule => {
                            rule.enabled = target;
                        });
                    } else {
                        showToast(t("Failed to toggle status"), 'error');
                        await this.loadManagedDomains();
                    }
                } catch (e) {
                    console.error('Error toggling managed domain status:', e);
                }
            },

            async mChangeGroup(group, newGroupId) {
                try {
                    const results = await Promise.all(group.rules.map(rule =>
                        fetch(`${API_BASE}/managed-domains/${rule.id}`, {
                            method: 'PUT',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({group_id: newGroupId})
                        })
                    ));
                    if (results.every(r => r.ok)) {
                        group.rules.forEach(rule => {
                            rule.group_id = newGroupId;
                        });
                        group.group_id = newGroupId;
                    } else {
                        const errorText = await results.find(r => !r.ok).text();
                        showToast(t("Failed to change group: ") + errorText, 'error');
                        await this.loadManagedDomains();
                    }
                } catch (e) {
                    console.error('Error changing managed domain group:', e);
                    await this.loadManagedDomains();
                }
            },

            async mDeleteGroup(group) {
                const what = group.rules.length === 1
                    ? group.first.domain
                    : tn('{count} domain', '{count} domains', group.rules.length);
                if (!confirm(t("Delete managed domain \"{0}\" ({1})? This cannot be undone.", {0: group.name, 1: what}))) {
                    return;
                }

                try {
                    const results = await Promise.all(group.rules.map(rule =>
                        fetch(`${API_BASE}/managed-domains/${rule.id}`, {method: 'DELETE'})
                    ));
                    if (results.every(r => r.ok)) {
                        await this.loadManagedDomains();
                    } else {
                        const errorText = await results.find(r => !r.ok).text();
                        showToast(t("Failed to delete: ") + errorText, 'error');
                        await this.loadManagedDomains();
                    }
                } catch (e) {
                    console.error('Error deleting managed domain:', e);
                    showToast(t("Network error: ") + e.message, 'error');
                }
            },

            // ===================== REGEX FILTERS =====================

            async loadRegexFilters() {
                this.rgLoading = true;
                try {
                    const res = await fetch(`${API_BASE}/regex-filters`);
                    if (res.ok) {
                        this.rgFilters = await res.json();
                        await this.$nextTick();
                        scheduleLucide(0);
                    }
                } catch (e) {
                    console.error('Failed to load regex filters:', e);
                } finally {
                    this.rgLoading = false;
                }
            },

            rgEditFilter(filter) {
                this.rgEditingFilter = filter;
                this.rgForm = {
                    name: filter.name,
                    pattern: filter.pattern,
                    action: filter.action,
                    group_id: filter.group_id,
                    comment: filter.comment || '',
                    enabled: filter.enabled
                };
                this.rgFormError = '';
                this.$nextTick(() => scheduleLucide());
            },

            rgCancelForm() {
                this.rgEditingFilter = null;
                this.rgFormError = '';
                this.rgForm = {
                    name: '',
                    pattern: '',
                    action: 'deny',
                    group_id: this.defaultGroupId(),
                    comment: '',
                    enabled: true
                };
            },

            async rgSaveFilter() {
                this.rgFormError = '';

                const payload = {
                    name: this.rgForm.name.trim(),
                    pattern: this.rgForm.pattern.trim(),
                    action: this.rgForm.action,
                    group_id: parseInt(this.rgForm.group_id),
                    comment: this.rgForm.comment.trim() || null,
                    enabled: this.rgForm.enabled
                };

                try {
                    let res;
                    if (this.rgEditingFilter) {
                        res = await fetch(`${API_BASE}/regex-filters/${this.rgEditingFilter.id}`, {
                            method: 'PUT',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(payload)
                        });
                    } else {
                        res = await fetch(`${API_BASE}/regex-filters`, {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(payload)
                        });
                    }

                    if (res.ok) {
                        await this.loadRegexFilters();
                        this.rgCancelForm();
                    } else {
                        const errorText = await res.text();
                        this.rgFormError = errorText || t("Failed to save regex filter");
                    }
                } catch (e) {
                    console.error('Error saving regex filter:', e);
                    this.rgFormError = t("Network error: ") + e.message;
                }
            },

            async rgToggleStatus(filter) {
                try {
                    const res = await fetch(`${API_BASE}/regex-filters/${filter.id}`, {
                        method: 'PUT',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({enabled: !filter.enabled})
                    });
                    if (res.ok) {
                        filter.enabled = !filter.enabled;
                    } else {
                        showToast(t("Failed to toggle status"), 'error');
                    }
                } catch (e) {
                    console.error('Error toggling regex filter status:', e);
                }
            },

            async rgChangeGroup(filter, newGroupId) {
                try {
                    const res = await fetch(`${API_BASE}/regex-filters/${filter.id}`, {
                        method: 'PUT',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({group_id: newGroupId})
                    });
                    if (res.ok) {
                        filter.group_id = newGroupId;
                    } else {
                        const errorText = await res.text();
                        showToast(t("Failed to change group: ") + errorText, 'error');
                        await this.loadRegexFilters();
                    }
                } catch (e) {
                    console.error('Error changing regex filter group:', e);
                    await this.loadRegexFilters();
                }
            },

            async rgDeleteFilter(filter) {
                if (!confirm(t("Delete regex filter \"{0}\" ({1})? This cannot be undone.", {0: filter.name, 1: filter.pattern}))) {
                    return;
                }

                try {
                    const res = await fetch(`${API_BASE}/regex-filters/${filter.id}`, {
                        method: 'DELETE'
                    });
                    if (res.ok) {
                        await this.loadRegexFilters();
                    } else {
                        const errorText = await res.text();
                        showToast(t("Failed to delete: ") + errorText, 'error');
                    }
                } catch (e) {
                    console.error('Error deleting regex filter:', e);
                    showToast(t("Network error: ") + e.message, 'error');
                }
            },

            async runTest() {
                this.testError = '';
                this.testResult = null;
                let domain = this.testForm.domain.trim();
                if (domain.includes('://')) {
                    try {
                        const url = new URL(domain);
                        domain = (url.protocol === 'http:' || url.protocol === 'https:') ? url.hostname : '';
                    } catch {
                        domain = '';
                    }
                }
                if (!domain) {
                    this.testError = t("Enter a valid domain or HTTP(S) URL");
                    return;
                }

                this.testLoading = true;
                try {
                    const res = await fetch(`${API_BASE}/block-filter/test`, {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({
                            domain,
                            group_id: parseInt(this.testForm.group_id)
                        })
                    });
                    if (res.ok) {
                        this.testResult = await res.json();
                    } else {
                        this.testError = (await res.text()) || t("Failed to test domain");
                    }
                } catch (e) {
                    console.error('Error testing domain:', e);
                    this.testError = t("Network error: ") + e.message;
                } finally {
                    this.testLoading = false;
                    this.$nextTick(() => scheduleLucide());
                }
            },

            async runBacktest() {
                this.btError = '';
                this.btResult = null;
                this.btLoading = true;
                try {
                    const splitLines = s => (s || '')
                        .split(/\r?\n/)
                        .map(d => d.trim())
                        .filter(d => d.length > 0);
                    const payload = {
                        action: this.btForm.action,
                        group_id: parseInt(this.btForm.group_id),
                        window_hours: Number(this.btForm.window_hours) || 24,
                        limit: parseInt(this.btForm.limit) || 20000,
                        list: splitLines(this.btForm.list),
                        regexes: splitLines(this.btForm.regexes)
                    };
                    const res = await fetch(`${API_BASE}/block-filter/backtest`, {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify(payload)
                    });
                    if (res.ok) {
                        this.btResult = await res.json();
                    } else {
                        this.btError = (await res.text()) || t("Failed to run backtest");
                    }
                } catch (e) {
                    console.error('Error running backtest:', e);
                    this.btError = t("Network error: ") + e.message;
                } finally {
                    this.btLoading = false;
                    this.$nextTick(() => scheduleLucide());
                }
            },

            toggleTheme() {
                this.theme = this.theme === 'light' ? 'dark' : 'light';
                localStorage.setItem('theme', this.theme);
                document.documentElement.classList.toggle('dark', this.theme === 'dark');
                scheduleLucide();
            }
        }
    }
