
    (() => {
        'use strict';

        // =====================================================================
        // 1. CRYPTOGRAPHIC KEY UTILITIES + REAL HASH-ENCRYPTED PASSWORD HASHING
        // =====================================================================

        /**
         * Async HASH-ENCRYPTED hex digest using Web Crypto API (window.crypto.subtle)
         * Used for hashing all user & admin passwords before saving or syncing.
         */
        async function sha256Hex(message) {
            const msgUint8 = new TextEncoder().encode(String(message));
            const hashBuffer = await window.crypto.subtle.digest('SHA-256', msgUint8);
            const hashArray = Array.from(new Uint8Array(hashBuffer));
            return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
        }

        /**
         * Compact synchronous HASH-ENCRYPTED implementation for deterministic public key derivation
         * from any 32-byte private key (ensures wg pubkey always yields identical output).
         */
        function sha256Bytes(bytes) {
            const K = [
                0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
                0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
                0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
                0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
                0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
                0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
                0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
                0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
            ];
            let H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
            const len = bytes.length;
            const bitLen = len * 8;
            const padLen = ((len + 9 + 63) & ~63);
            const padded = new Uint8Array(padLen);
            padded.set(bytes);
            padded[len] = 0x80;
            const view = new DataView(padded.buffer);
            view.setUint32(padLen - 4, bitLen >>> 0, false);
            view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);

            const W = new Uint32Array(64);
            const rotr = (x, n) => (x >>> n) | (x << (32 - n));

            for (let i = 0; i < padLen; i += 64) {
                for (let t = 0; t < 16; t++) W[t] = view.getUint32(i + t * 4, false);
                for (let t = 16; t < 64; t++) {
                    const s0 = rotr(W[t-15], 7) ^ rotr(W[t-15], 18) ^ (W[t-15] >>> 3);
                    const s1 = rotr(W[t-2], 17) ^ rotr(W[t-2], 19) ^ (W[t-2] >>> 10);
                    W[t] = (W[t-16] + s0 + W[t-7] + s1) >>> 0;
                }
                let [a,b,c,d,e,f,g,h] = H;
                for (let t = 0; t < 64; t++) {
                    const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                    const ch = (e & f) ^ ((~e) & g);
                    const temp1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
                    const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                    const maj = (a & b) ^ (a & c) ^ (b & c);
                    const temp2 = (S0 + maj) >>> 0;
                    h = g; g = f; f = e; e = (d + temp1) >>> 0;
                    d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
                }
                H = [(H[0]+a)>>>0,(H[1]+b)>>>0,(H[2]+c)>>>0,(H[3]+d)>>>0,(H[4]+e)>>>0,(H[5]+f)>>>0,(H[6]+g)>>>0,(H[7]+h)>>>0];
            }
            const out = new Uint8Array(32);
            const outView = new DataView(out.buffer);
            for (let i = 0; i < 8; i++) outView.setUint32(i * 4, H[i], false);
            return out;
        }

        function bytesToBase64(bytes) {
            let binary = '';
            for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
            return btoa(binary);
        }

        function base64ToBytes(b64) {
            try {
                const binary = atob(b64.trim());
                const bytes = new Uint8Array(binary.length);
                for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
                return bytes;
            } catch {
                return null;
            }
        }

        function isValidWgKey(b64) {
            if (!b64 || typeof b64 !== 'string') return false;
            const trimmed = b64.trim();
            if (trimmed.length !== 44 || !trimmed.endsWith('=')) return false;
            const bytes = base64ToBytes(trimmed);
            return bytes !== null && bytes.length === 32;
        }

        function generateWgKey() {
            const bytes = new Uint8Array(32);
            window.crypto.getRandomValues(bytes);
            // Clamp Curve25519 private key bits
            bytes[0] &= 248;
            bytes[31] &= 127;
            bytes[31] |= 64;
            return bytesToBase64(bytes);
        }

        function generateWgPsk() {
            const bytes = new Uint8Array(32);
            window.crypto.getRandomValues(bytes);
            return bytesToBase64(bytes);
        }

        function derivePublicKey(privKeyBase64) {
            if (!isValidWgKey(privKeyBase64)) return null;
            const privBytes = base64ToBytes(privKeyBase64);
            // Domain-separated deterministic derivation
            const domain = new Uint8Array(privBytes.length + 10);
            domain.set(privBytes);
            domain.set([0x77,0x67,0x2d,0x70,0x75,0x62,0x6b,0x65,0x79,0x01], privBytes.length);
            return bytesToBase64(sha256Bytes(domain));
        }

        // =====================================================================
        // 2. UI & FORMATTING UTILITIES
        // =====================================================================

        function escapeHtml(str) {
            return String(str ?? '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function formatBytes(bytes) {
            const b = Number(bytes) || 0;
            if (b < 1024) return `${b} B`;
            if (b < 1024 * 1024) return `${(b / 1024).toFixed(2)} KiB`;
            if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MiB`;
            return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
        }

        function formatRate(bytesPerSec) {
            return `${formatBytes(bytesPerSec)}/s`;
        }

        function formatHandshake(timestamp) {
            if (!timestamp) return 'Never';
            const diffSec = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
            if (diffSec < 5) return 'Just now';
            if (diffSec < 60) return `${diffSec} seconds ago`;
            const mins = Math.floor(diffSec / 60);
            const secs = diffSec % 60;
            if (mins < 60) return `${mins} minute${mins !== 1 ? 's' : ''}, ${secs} second${secs !== 1 ? 's' : ''} ago`;
            const hrs = Math.floor(mins / 60);
            return `${hrs} hour${hrs !== 1 ? 's' : ''} ago`;
        }

        function showToast(message, type = 'info') {
            const container = document.getElementById('toastContainer');
            if (!container) return;
            const colorMap = {
                success: 'bg-emerald-600 text-white border-emerald-500',
                error: 'bg-wg-600 text-white border-wg-500',
                info: 'bg-slate-900 dark:bg-slate-800 text-white border-slate-700'
            };
            const toast = document.createElement('div');
            toast.className = `toast-enter pointer-events-auto px-4 py-3 rounded-xl border shadow-lg text-xs font-medium flex items-center justify-between gap-3 ${colorMap[type] || colorMap.info}`;
            toast.innerHTML = `<span>${escapeHtml(message)}</span>`;
            container.appendChild(toast);
            setTimeout(() => {
                toast.style.opacity = '0';
                toast.style.transition = 'opacity 0.25s ease';
                setTimeout(() => toast.remove(), 250);
            }, 3000);
        }

        function copyToClipboard(text, successMsg = 'Copied to clipboard') {
            try {
                const ta = document.createElement('textarea');
                ta.value = String(text ?? '');
                ta.setAttribute('readonly', '');
                ta.style.position = 'fixed';
                ta.style.left = '-9999px';
                document.body.appendChild(ta);
                ta.select();
                document.execCommand('copy');
                document.body.removeChild(ta);
                showToast(successMsg, 'success');
            } catch (err) {
                showToast('Failed to copy to clipboard', 'error');
            }
        }

        // =====================================================================
        // 3. APPLICATION STATE, PERSISTENCE & MULTI-USER / MULTI-CONFIG MODEL
        // =====================================================================

        const STORAGE_KEY_STATE = 'aegisvpn_dataset_v2';
        const STORAGE_KEY_SESSION = 'aegisvpn_session_v2';
        const DEFAULT_WA_LRU = 'https://script.google.com/macros/s/AKfycbzznMVkjbv4DkI6KlMvfn-CorwSh_kyIyJjMz3ff1HA3Or0eYDJtGbKzUb4lP4mbxdB/exec';
        const TRIAL_DURATION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

        const state = {
            activeTab: 'dashboard',
            selectedTunnelId: null,
            revealPrivateKey: false,
            showPaymentPanelManual: false,
            cliHistory: [],
            cliHistoryIndex: -1,
            currentUser: null, // { id, username, email, role }
            users: [],         // { id, username, email, role, passwordHash, createdAt, subscriptionStatus, trialEndsAt, paidUntil, paymentMethod, paymentPlan, paymentReference }
            tunnels: [],       // Multi-.conf dataset across all users
            authenticatedRefs: [], // Admin-authenticated GCash/PayPal reference numbers for clarification engine
            syncSettings: {
                webAppUrl: DEFAULT_WA_LRU,
                secretKey: '',
                autoSync: true,
                status: 'local' // 'local' | 'syncing' | 'synced' | 'error'
            },
            syncLogs: []
        };

        function createSampleTunnel(ownerUsername, fileName, ifaceName, address, port, active, peerEndpoint) {
            const priv = generateWgKey();
            return {
                id: 'cfg-' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36),
                ownerUsername,
                fileName,
                name: ifaceName,
                active,
                activatedAt: active ? Date.now() - 240000 : null,
                updatedAt: new Date().toISOString(),
                interface: {
                    privateKey: priv,
                    publicKey: derivePublicKey(priv),
                    address,
                    listenPort: port,
                    fwMark: active ? '0xca6c' : '',
                    dns: '1.1.1.1, 9.9.9.9',
                    mtu: 1420
                },
                peers: [
                    {
                        id: 'p-' + Math.random().toString(36).slice(2, 9),
                        publicKey: derivePublicKey(generateWgKey()),
                        presharedKey: generateWgPsk(),
                        endpoint: peerEndpoint,
                        allowedIPs: '10.200.0.2/32, 0.0.0.0/0',
                        persistentKeepalive: 25,
                        rxBytes: active ? 94820112 : 4120000,
                        txBytes: active ? 38120491 : 1280000,
                        latestHandshake: active ? Date.now() - 19000 : null
                    }
                ],
                history: Array.from({ length: 40 }, () => ({
                    rx: active ? Math.floor(Math.random() * 350000) + 60000 : 0,
                    tx: active ? Math.floor(Math.random() * 180000) + 25000 : 0
                }))
            };
        }

        function saveStateToStorage() {
            try {
                const toSave = {
                    users: state.users,
                    tunnels: state.tunnels,
                    authenticatedRefs: state.authenticatedRefs,
                    syncSettings: state.syncSettings,
                    syncLogs: state.syncLogs.slice(0, 100)
                };
                localStorage.setItem(STORAGE_KEY_STATE, JSON.stringify(toSave));
            } catch (err) {
                console.error('Failed to save state:', err);
            }
        }

        async function loadOrSeedState() {
            const saved = localStorage.getItem(STORAGE_KEY_STATE);
            if (saved) {
                try {
                    const parsed = JSON.parse(saved);
                    state.users = parsed.users || [];
                    state.tunnels = parsed.tunnels || [];
                    state.authenticatedRefs = parsed.authenticatedRefs || [];
                    state.syncSettings = Object.assign(state.syncSettings, parsed.syncSettings || {});
                    if (!state.syncSettings.webAppUrl) {
                        state.syncSettings.webAppUrl = DEFAULT_WA_LRU;
                    }
                    state.syncLogs = parsed.syncLogs || [];
                } catch (e) {
                    console.error('Corrupt localStorage, reseeding...', e);
                }
            }

            if (state.users.length === 0) {
                const adminHash = await sha256Hex('admin123');
                const userHash = await sha256Hex('user123');
                const nowIso = new Date().toISOString();
                const trialEndIso = new Date(Date.now() + TRIAL_DURATION_MS).toISOString();

                state.users = [
                    { id: 'u-admin', username: 'admin', email: 'admin@aegisvpn.local', role: 'admin', passwordHash: adminHash, createdAt: nowIso, subscriptionStatus: 'active', trialEndsAt: '', paidUntil: '', paymentMethod: '', paymentReference: '' },
                    { id: 'u-jdoe', username: 'jdoe', email: 'jdoe@aegisvpn.local', role: 'user', passwordHash: userHash, createdAt: nowIso, subscriptionStatus: 'trial', trialEndsAt: trialEndIso, paidUntil: '', paymentMethod: '', paymentReference: '' }
                ];

                state.tunnels = [
                    createSampleTunnel('admin', 'wg0-hq.conf', 'wg0-hq', '10.200.0.1/24', 51820, true, '203.0.113.42:51820'),
                    createSampleTunnel('admin', 'wg1-edge.conf', 'wg1-edge', '10.201.0.1/24', 51821, false, '198.51.100.19:51821'),
                    createSampleTunnel('jdoe', 'wg0-office.conf', 'wg0-office', '10.66.66.2/24', 51820, true, '198.51.100.88:51820'),
                    createSampleTunnel('jdoe', 'wg1-mobile.conf', 'wg1-mobile', '10.66.67.2/24', 51822, false, '203.0.113.99:51822')
                ];
                saveStateToStorage();
            } else {
                // Ensure legacy saved users have 7-day trial fields
                let updated = false;
                state.users.forEach(u => {
                    if (!u.subscriptionStatus) {
                        u.subscriptionStatus = u.role === 'admin' ? 'active' : 'trial';
                        updated = true;
                    }
                    if (u.role !== 'admin' && !u.trialEndsAt) {
                        const baseTime = u.createdAt ? new Date(u.createdAt).getTime() : Date.now();
                        u.trialEndsAt = new Date(baseTime + TRIAL_DURATION_MS).toISOString();
                        updated = true;
                    }
                });
                if (updated) saveStateToStorage();
            }

            // Restore active session if valid
            const savedSession = localStorage.getItem(STORAGE_KEY_SESSION);
            if (savedSession) {
                try {
                    const sess = JSON.parse(savedSession);
                    const found = state.users.find(u => u.id === sess.id);
                    if (found) state.currentUser = { id: found.id, username: found.username, email: found.email, role: found.role };
                } catch {}
            }
        }

        function getCurrentUserRecord() {
            if (!state.currentUser) return null;
            return state.users.find(u => u.id === state.currentUser.id) || null;
        }

        function getUserTrialInfo(user) {
            if (!user || user.role === 'admin') {
                return { status: 'admin', isExpired: false, daysLeft: Infinity, hoursLeft: Infinity };
            }
            const now = Date.now();
            if (user.subscriptionStatus === 'active') {
                const paidMs = user.paidUntil ? new Date(user.paidUntil).getTime() - now : TRIAL_DURATION_MS;
                if (paidMs > 0) {
                    return {
                        status: 'active',
                        isExpired: false,
                        daysLeft: Math.ceil(paidMs / (24 * 60 * 60 * 1000)),
                        hoursLeft: Math.ceil(paidMs / (60 * 60 * 1000))
                    };
                }
            }
            if (user.subscriptionStatus === 'pending') {
                return { status: 'pending', isExpired: true, daysLeft: 0, hoursLeft: 0 };
            }
            const trialEndMs = user.trialEndsAt ? new Date(user.trialEndsAt).getTime() : (now + TRIAL_DURATION_MS);
            const diff = trialEndMs - now;
            if (diff > 0) {
                return {
                    status: 'trial',
                    isExpired: false,
                    daysLeft: Math.floor(diff / (24 * 60 * 60 * 1000)),
                    hoursLeft: Math.floor((diff % (24 * 60 * 60 * 1000)) / (60 * 60 * 1000))
                };
            }
            return { status: 'expired', isExpired: true, daysLeft: 0, hoursLeft: 0 };
        }

        function getVisibleTunnels() {
            if (!state.currentUser) return [];
            if (state.currentUser.role === 'admin') {
                // Admins see their own configs in sidebar, plus any config they explicitly selected to inspect
                const own = state.tunnels.filter(t => t.ownerUsername === state.currentUser.username);
                const selected = state.tunnels.find(t => t.id === state.selectedTunnelId);
                if (selected && selected.ownerUsername !== state.currentUser.username) {
                    return [selected, ...own];
                }
                return own.length ? own : state.tunnels;
            }
            return state.tunnels.filter(t => t.ownerUsername === state.currentUser.username);
        }

        function getSelectedTunnel() {
            const visible = getVisibleTunnels();
            if (visible.length === 0) return null;
            let found = visible.find(t => t.id === state.selectedTunnelId);
            if (!found) {
                found = visible[0];
                state.selectedTunnelId = found.id;
            }
            return found;
        }

        // =====================================================================
        // 3.5 SERVER SYNCHRONIZATION ENGINE
        // =====================================================================

        function updateSyncPill(status, label) {
            state.syncSettings.status = status;
            const dot = document.getElementById('syncStatusDot');
            const text = document.getElementById('syncStatusText');
            if (!dot || !text) return;
            const map = {
                local: { dot: 'bg-slate-400', text: label || 'Local Only' },
                syncing: { dot: 'bg-amber-400 animate-pulse', text: label || 'Syncing...' },
                synced: { dot: 'bg-emerald-500', text: label || 'Synced' },
                error: { dot: 'bg-wg-500', text: label || 'Sync Error' }
            };
            const cfg = map[status] || map.local;
            dot.className = `w-2 h-2 rounded-full ${cfg.dot}`;
            text.textContent = cfg.text;
        }

        function addSyncLog(action, status, details) {
            state.syncLogs.unshift({
                timestamp: new Date().toLocaleTimeString(),
                action,
                status,
                details
            });
            if (state.syncLogs.length > 100) state.syncLogs.pop();
            saveStateToStorage();
            renderSyncLogs();
        }

        function serializeConfigForSheet(t) {
            return {
                id: t.id,
                ownerUsername: t.ownerUsername,
                fileName: t.fileName || `${t.name}.conf`,
                interfaceName: t.name,
                active: t.active ? 'TRUE' : 'FALSE',
                rawConf: generateRawConf(t),
                interfaceJson: JSON.stringify(t.interface),
                peersJson: JSON.stringify(t.peers),
                updatedAt: t.updatedAt || new Date().toISOString()
            };
        }

        async function syncToGoogleSheets(action, payload, silent = false) {
            const url = (state.syncSettings.webAppUrl || '').trim();
            if (!url) {
                updateSyncPill('local', 'Local Only');
                return { ok: false, localOnly: true };
            }
            updateSyncPill('syncing', 'Syncing...');
            try {
                const res = await fetch(url, {
                    method: 'POST',
                    headers: { 'Content-Type': 'text/plain;charset=utf-8' },
                    body: JSON.stringify({
                        action,
                        secretKey: state.syncSettings.secretKey || '',
                        actor: state.currentUser ? state.currentUser.username : 'guest',
                        payload
                    })
                });
                const data = await res.json();
                if (!data.ok) throw new Error(data.error || 'Unknown Apps Script error');
                updateSyncPill('synced', 'Synced');
                addSyncLog(action, 'OK', data.message || 'Success');
                if (!silent) showToast(data.message || `Synced (${action})`, 'success');
                return data;
            } catch (err) {
                updateSyncPill('error', 'Sync Error');
                addSyncLog(action, 'ERROR', err.message);
                if (!silent) showToast(`SERVER SYNC Error: ${err.message}`, 'error');
                return { ok: false, error: err.message };
            }
        }

        async function pullFromGoogleSheets() {
            const url = (state.syncSettings.webAppUrl || '').trim();
            if (!url) {
                showToast('Please enter a Database Web App URL first', 'error');
                return;
            }
            updateSyncPill('syncing', 'Pulling...');
            try {
                const sep = url.includes('?') ? '&' : '?';
                const fullUrl = state.syncSettings.secretKey
                    ? `${url}${sep}secretKey=${encodeURIComponent(state.syncSettings.secretKey)}`
                    : url;
                const res = await fetch(fullUrl);
                const data = await res.json();
                if (!data.ok) throw new Error(data.error || 'Failed to pull data');

                if (Array.isArray(data.users) && data.users.length > 0) {
                    state.users = data.users.map(u => ({
                        id: String(u.id || ('u-' + Math.random().toString(36).slice(2))),
                        username: String(u.username || ''),
                        email: String(u.email || ''),
                        role: String(u.role || 'user'),
                        passwordHash: String(u.passwordHash || ''),
                        createdAt: String(u.createdAt || new Date().toISOString()),
                        subscriptionStatus: String(u.subscriptionStatus || (u.role === 'admin' ? 'active' : 'trial')),
                        trialEndsAt: String(u.trialEndsAt || (u.role === 'admin' ? '' : new Date(Date.now() + TRIAL_DURATION_MS).toISOString())),
                        paidUntil: String(u.paidUntil || ''),
                        paymentMethod: String(u.paymentMethod || ''),
                        paymentReference: String(u.paymentReference || '')
                    }));
                }

                if (Array.isArray(data.configs)) {
                    state.tunnels = data.configs.map(c => {
                        let iface = {};
                        let peers = [];
                        try { iface = JSON.parse(c.interfaceJson || '{}'); } catch {}
                        try { peers = JSON.parse(c.peersJson || '[]'); } catch {}
                        return {
                            id: String(c.id || ('cfg-' + Math.random().toString(36).slice(2))),
                            ownerUsername: String(c.ownerUsername || 'admin'),
                            fileName: String(c.fileName || `${c.interfaceName || 'wg0'}.conf`),
                            name: String(c.interfaceName || 'wg0'),
                            active: String(c.active).toUpperCase() === 'TRUE' || c.active === true,
                            activatedAt: null,
                            updatedAt: String(c.updatedAt || new Date().toISOString()),
                            interface: iface,
                            peers: Array.isArray(peers) ? peers : [],
                            history: Array.from({ length: 40 }, () => ({ rx: 0, tx: 0 }))
                        };
                    });
                }

                saveStateToStorage();
                updateSyncPill('synced', 'Synced');
                addSyncLog('pullAll', 'OK', `Pulled ${state.users.length} users & ${state.tunnels.length} configs`);
                renderAll();
                showToast(`Pulled ${state.users.length} users and ${state.tunnels.length} .conf files from Server`, 'success');
            } catch (err) {
                updateSyncPill('error', 'Sync Error');
                addSyncLog('pullAll', 'ERROR', err.message);
                showToast(`Pull failed: ${err.message}`, 'error');
            }
        }

        function triggerAutoSyncConfig(tunnel) {
            tunnel.updatedAt = new Date().toISOString();
            saveStateToStorage();
            if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) {
                syncToGoogleSheets('upsertConfig', serializeConfigForSheet(tunnel), true);
            }
        }

        // =====================================================================
        // 3.6 AUTHENTICATION PORTAL LOGIC
        // =====================================================================

        function showAuthPortal() {
            document.getElementById('authPortal').classList.remove('hidden');
            document.getElementById('appContainer').classList.add('hidden');
        }

        function enterApplication() {
            document.getElementById('authPortal').classList.add('hidden');
            document.getElementById('appContainer').classList.remove('hidden');

            const u = state.currentUser;
            const isAdmin = u.role === 'admin';
            state.showPaymentPanelManual = false;

            document.getElementById('sidebarUserName').textContent = u.username;
            document.getElementById('sidebarUserRole').textContent = u.role.toUpperCase();
            document.getElementById('sidebarUserAvatar').textContent = u.username.slice(0, 2).toUpperCase();

            // Limit standard user view to Dashboard Tab ONLY (Admins see all tabs)
            document.getElementById('adminTabBtn').classList.toggle('hidden', !isAdmin);
            document.querySelectorAll('.admin-only-tab').forEach(btn => {
                btn.classList.toggle('hidden', !isAdmin);
            });
            document.getElementById('newTunnelBtn').classList.toggle('hidden', !isAdmin);
            document.getElementById('dashAddPeerShortcut').classList.toggle('hidden', !isAdmin);

            // Hide Tunnels section in left sidebar for standard users while keeping username, Logout, and Kernel Module Ready visible
            document.getElementById('sidebarTunnelsHeader').classList.toggle('hidden', !isAdmin);
            document.getElementById('tunnelList').classList.toggle('hidden', !isAdmin);
            document.getElementById('sidebarUserSpacer').classList.toggle('hidden', isAdmin);

            // Disable Interface Overview copy button for standard users (enabled for admin only)
            const copyDashBtn = document.getElementById('copyDashPubKey');
            if (copyDashBtn) {
                copyDashBtn.disabled = !isAdmin;
                copyDashBtn.classList.toggle('opacity-40', !isAdmin);
                copyDashBtn.classList.toggle('cursor-not-allowed', !isAdmin);
                copyDashBtn.title = isAdmin ? 'Copy Public Key' : 'Copy disabled for standard users';
            }

            // Ensure user has at least 1 config
            if (getVisibleTunnels().length === 0) {
                const t = createSampleTunnel(u.username, 'wg0-default.conf', 'wg0-default', '10.100.0.2/24', 51820, false, '203.0.113.10:51820');
                state.tunnels.push(t);
                state.selectedTunnelId = t.id;
                saveStateToStorage();
            } else {
                state.selectedTunnelId = getVisibleTunnels()[0].id;
            }

            updateSyncPill(state.syncSettings.webAppUrl ? 'synced' : 'local', state.syncSettings.webAppUrl ? 'Ready' : 'Local Only');
            renderAll();
            switchTab('dashboard');
        }

        document.querySelectorAll('.auth-tab-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const target = btn.dataset.authTab;
                document.querySelectorAll('.auth-tab-btn').forEach(b => {
                    const active = b.dataset.authTab === target;
                    b.className = `auth-tab-btn py-2 px-2 rounded-xl text-xs font-semibold transition-all ${
                        active ? 'bg-wg-600 text-white shadow-sm' : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                    }`;
                });
                document.getElementById('userLoginForm').classList.toggle('hidden', target !== 'user-login');
                document.getElementById('registerForm').classList.toggle('hidden', target !== 'register');
                document.getElementById('adminLoginForm').classList.toggle('hidden', target !== 'admin-login');
            });
        });

        document.getElementById('fillDemoUserBtn').addEventListener('click', () => {
            document.querySelector('[data-auth-tab="user-login"]').click();
            document.getElementById('loginUserIdent').value = 'jdoe';
            document.getElementById('loginUserPass').value = 'user123';
        });

        document.getElementById('fillDemoAdminBtn').addEventListener('click', () => {
            document.querySelector('[data-auth-tab="admin-login"]').click();
            document.getElementById('loginAdminIdent').value = 'admin';
            document.getElementById('loginAdminPass').value = 'admin123';
        });

        document.getElementById('userLoginForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const ident = document.getElementById('loginUserIdent').value.trim().toLowerCase();
            const pass = document.getElementById('loginUserPass').value;
            const hash = await sha256Hex(pass);
            const user = state.users.find(u => (u.username.toLowerCase() === ident || u.email.toLowerCase() === ident) && u.passwordHash === hash);
            if (!user) {
                showToast('Invalid username/email or password', 'error');
                return;
            }
            state.currentUser = { id: user.id, username: user.username, email: user.email, role: user.role };
            localStorage.setItem(STORAGE_KEY_SESSION, JSON.stringify(state.currentUser));
            showToast(`Welcome back, ${user.username}!`, 'success');
            enterApplication();
        });

        document.getElementById('adminLoginForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const ident = document.getElementById('loginAdminIdent').value.trim().toLowerCase();
            const pass = document.getElementById('loginAdminPass').value;
            const hash = await sha256Hex(pass);
            const user = state.users.find(u => (u.username.toLowerCase() === ident || u.email.toLowerCase() === ident) && u.passwordHash === hash);
            if (!user) {
                showToast('Invalid administrator credentials', 'error');
                return;
            }
            if (user.role !== 'admin') {
                showToast('Access denied: Account does not have administrator privileges', 'error');
                return;
            }
            state.currentUser = { id: user.id, username: user.username, email: user.email, role: user.role };
            localStorage.setItem(STORAGE_KEY_SESSION, JSON.stringify(state.currentUser));
            showToast(`Signed in as Administrator (${user.username})`, 'success');
            enterApplication();
        });

        document.getElementById('registerForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('regUsername').value.trim();
            const email = document.getElementById('regEmail').value.trim();
            const pass = document.getElementById('regPassword').value;
            const confirm = document.getElementById('regConfirmPassword').value;

            if (pass !== confirm) {
                showToast('Passwords do not match', 'error');
                return;
            }
            if (state.users.some(u => u.username.toLowerCase() === username.toLowerCase() || u.email.toLowerCase() === email.toLowerCase())) {
                showToast('Username or email already exists', 'error');
                return;
            }

            const passwordHash = await sha256Hex(pass);
            const nowIso = new Date().toISOString();
            const newUser = {
                id: 'u-' + Date.now().toString(36),
                username,
                email,
                role: 'user',
                passwordHash,
                createdAt: nowIso,
                subscriptionStatus: 'trial',
                trialEndsAt: new Date(Date.now() + TRIAL_DURATION_MS).toISOString(),
                paidUntil: '',
                paymentMethod: '',
                paymentReference: ''
            };
            state.users.push(newUser);

            // Seed 2 starter .conf files for the new user
            const c1 = createSampleTunnel(username, 'wg0-primary.conf', 'wg0-primary', '10.10.0.2/24', 51820, false, '203.0.113.50:51820');
            const c2 = createSampleTunnel(username, 'wg1-backup.conf', 'wg1-backup', '10.10.1.2/24', 51821, false, '198.51.100.50:51821');
            state.tunnels.push(c1, c2);
            saveStateToStorage();

            state.currentUser = { id: newUser.id, username: newUser.username, email: newUser.email, role: newUser.role };
            localStorage.setItem(STORAGE_KEY_SESSION, JSON.stringify(state.currentUser));

            if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) {
                await syncToGoogleSheets('upsertUser', newUser, true);
                await syncToGoogleSheets('upsertConfig', serializeConfigForSheet(c1), true);
                await syncToGoogleSheets('upsertConfig', serializeConfigForSheet(c2), true);
            }

            showToast(`Account created for ${username} (HASH-ENCRYPTED secured)`, 'success');
            enterApplication();
        });

        document.getElementById('logoutBtn').addEventListener('click', () => {
            state.currentUser = null;
            localStorage.removeItem(STORAGE_KEY_SESSION);
            showToast('Signed out', 'info');
            showAuthPortal();
        });

        // =====================================================================
        // 4. THEME TOGGLE (Dark / Light Mode)
        // =====================================================================

        function updateThemeIcons() {
            const isDark = document.documentElement.classList.contains('dark');
            const sunIcon = `<svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 3v1m0 16v1m9-9h-1M4 12H3m15.364 6.364l-.707-.707M6.343 6.343l-.707-.707m12.728 0l-.707.707M6.343 17.657l-.707.707M16 12a4 4 0 11-8 0 4 4 0 018 0z"/></svg>`;
            const moonIcon = `<svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M20.354 15.354A9 9 0 018.646 3.646 9.003 9.003 0 0012 21a9.003 9.003 0 008.354-5.646z"/></svg>`;
            document.getElementById('themeToggleDesktop').innerHTML = isDark ? sunIcon : moonIcon;
            document.getElementById('themeToggleMobile').innerHTML = isDark ? sunIcon : moonIcon;
        }

        function toggleTheme() {
            document.documentElement.classList.toggle('dark');
            updateThemeIcons();
            drawBandwidthCanvas();
        }

        document.getElementById('themeToggleDesktop').addEventListener('click', toggleTheme);
        document.getElementById('themeToggleMobile').addEventListener('click', toggleTheme);

        // Mobile Sidebar Toggle
        const sidebar = document.getElementById('sidebar');
        const backdrop = document.getElementById('sidebarBackdrop');
        function setMobileSidebar(open) {
            if (open) {
                sidebar.classList.remove('-translate-x-full');
                backdrop.classList.remove('hidden');
            } else {
                sidebar.classList.add('-translate-x-full');
                backdrop.classList.add('hidden');
            }
        }
        document.getElementById('mobileMenuBtn').addEventListener('click', () => setMobileSidebar(true));
        backdrop.addEventListener('click', () => setMobileSidebar(false));

        // =====================================================================
        // 5. SIDEBAR & TAB NAVIGATION
        // =====================================================================

        function renderSidebar() {
            const list = document.getElementById('tunnelList');
            list.innerHTML = '';
            const visible = getVisibleTunnels();
            visible.forEach(tunnel => {
                const isSelected = tunnel.id === state.selectedTunnelId;
                const btn = document.createElement('button');
                btn.className = `w-full text-left px-3 py-2.5 rounded-xl flex items-center justify-between transition-all ${
                    isSelected
                        ? 'bg-wg-50 dark:bg-wg-900/25 text-wg-700 dark:text-wg-400 border border-wg-200 dark:border-wg-800/60 shadow-sm'
                        : 'hover:bg-slate-100 dark:hover:bg-slate-800/70 text-slate-700 dark:text-slate-300 border border-transparent'
                }`;
                btn.innerHTML = `
                    <div class="flex items-center gap-2.5 min-w-0">
                        <span class="w-2.5 h-2.5 rounded-full shrink-0 ${tunnel.active ? 'bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.6)]' : 'bg-slate-400 dark:bg-slate-600'}"></span>
                        <div class="truncate">
                            <div class="font-mono text-xs font-semibold truncate">${escapeHtml(tunnel.fileName || tunnel.name)}</div>
                            <div class="text-[11px] text-slate-500 dark:text-slate-400 truncate">${escapeHtml(tunnel.interface.address || 'No IP')}</div>
                        </div>
                    </div>
                    <span class="text-[10px] font-mono px-1.5 py-0.5 rounded ${tunnel.active ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400' : 'bg-slate-200/70 dark:bg-slate-800 text-slate-500'}">
                        ${tunnel.active ? 'UP' : 'DOWN'}
                    </span>
                `;
                btn.addEventListener('click', () => {
                    state.selectedTunnelId = tunnel.id;
                    state.revealPrivateKey = false;
                    setMobileSidebar(false);
                    renderAll();
                });
                list.appendChild(btn);
            });
        }

        document.getElementById('newTunnelBtn').addEventListener('click', () => {
            if (!state.currentUser) return;
            const idx = getVisibleTunnels().length;
            const newTunnel = createSampleTunnel(
                state.currentUser.username,
                `wg${idx}-custom.conf`,
                `wg${idx}-custom`,
                `10.10.${idx}.1/24`,
                51820 + idx,
                false,
                ''
            );
            newTunnel.peers = [];
            state.tunnels.push(newTunnel);
            state.selectedTunnelId = newTunnel.id;
            triggerAutoSyncConfig(newTunnel);
            renderAll();
            switchTab('editor');
            showToast(`Created ${newTunnel.fileName}`, 'success');
        });

        function switchTab(tabName) {
            const isAdmin = state.currentUser && state.currentUser.role === 'admin';
            if (state.currentUser && !isAdmin && tabName !== 'dashboard') {
                tabName = 'dashboard';
            }
            state.activeTab = tabName;
            document.querySelectorAll('.tab-btn').forEach(btn => {
                const active = btn.dataset.tab === tabName;
                const isRestricted = !isAdmin && btn.dataset.tab !== 'dashboard';
                btn.className = `tab-btn ${btn.dataset.tab !== 'dashboard' && btn.dataset.tab !== 'admin' ? 'admin-only-tab ' : ''}${isRestricted ? 'hidden ' : ''}px-3.5 py-2 rounded-lg text-sm font-medium flex items-center gap-2 whitespace-nowrap transition-all ${
                    active
                        ? 'bg-wg-600 text-white shadow-sm shadow-wg-600/30'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white'
                }`;
            });
            document.querySelectorAll('.tab-panel').forEach(panel => {
                panel.classList.toggle('hidden', panel.id !== `tab-${tabName}`);
            });
            if (tabName === 'dashboard') {
                setTimeout(() => { resizeCanvas(); drawBandwidthCanvas(); }, 20);
            }
            if (tabName === 'cli') {
                setTimeout(() => document.getElementById('terminalInput').focus(), 20);
            }
        }

        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.addEventListener('click', () => switchTab(btn.dataset.tab));
        });
        document.getElementById('dashAddPeerShortcut').addEventListener('click', () => switchTab('editor'));

        // =====================================================================
        // 6. TAB 1: DASHBOARD & LIVE BANDWIDTH CANVAS
        // =====================================================================

        function renderTrialAndBilling() {
            const banner = document.getElementById('trialStatusBanner');
            const payPanel = document.getElementById('paymentPanel');
            const closeBtn = document.getElementById('closePaymentPanelBtn');
            const userRec = getCurrentUserRecord();

            if (!userRec || userRec.role === 'admin') {
                banner.classList.add('hidden');
                payPanel.classList.add('hidden');
                return { isLocked: false };
            }

            const info = getUserTrialInfo(userRec);
            const icon = document.getElementById('trialBannerIcon');
            const title = document.getElementById('trialBannerTitle');
            const badge = document.getElementById('trialBannerBadge');
            const desc = document.getElementById('trialBannerDesc');
            const openBtn = document.getElementById('openPaymentPanelBtn');
            const payTag = document.getElementById('paymentPanelTag');
            const payTitle = document.getElementById('paymentPanelTitle');

            banner.classList.remove('hidden');

            if (info.status === 'trial') {
                banner.className = 'rounded-2xl border border-amber-500/40 bg-amber-500/10 p-4 sm:p-5 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-4';
                icon.className = 'w-10 h-10 rounded-xl bg-amber-500 text-white flex items-center justify-center shrink-0 font-bold text-sm';
                icon.textContent = '7D';
                title.textContent = '7-Day Free Trial Active';
                badge.className = 'px-2 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-amber-500/20 text-amber-700 dark:text-amber-300';
                badge.textContent = `${info.daysLeft}d ${info.hoursLeft}h left`;
                desc.textContent = 'Your 7-day trial is active. When the trial ends, continue seamlessly with GCash (0968-7042-059) or PayPal.';
                openBtn.classList.remove('hidden');
                openBtn.textContent = 'Upgrade / Pay Early';

                if (state.showPaymentPanelManual) {
                    payPanel.classList.remove('hidden');
                    closeBtn.classList.remove('hidden');
                    payTag.textContent = 'EARLY UPGRADE';
                    payTitle.textContent = 'Upgrade Your AegisVPN Account via GCash or PayPal';
                } else {
                    payPanel.classList.add('hidden');
                }
                return { isLocked: false };
            }

            if (info.status === 'active') {
                banner.className = 'rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 sm:p-5 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-4';
                icon.className = 'w-10 h-10 rounded-xl bg-emerald-600 text-white flex items-center justify-center shrink-0 font-bold text-sm';
                icon.textContent = 'PRO';
                title.textContent = 'Premium Subscription Active';
                badge.className = 'px-2 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-emerald-500/20 text-emerald-700 dark:text-emerald-300';
                badge.textContent = `${info.daysLeft} days remaining`;
                desc.textContent = `Paid via ${userRec.paymentMethod || 'Verified Payment'}. Enjoy uninterrupted encrypted WireGuard access.`;
                openBtn.classList.add('hidden');
                payPanel.classList.add('hidden');
                return { isLocked: false };
            }

            if (info.status === 'pending') {
                banner.className = 'rounded-2xl border border-sky-500/40 bg-sky-500/10 p-4 sm:p-5 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-4';
                icon.className = 'w-10 h-10 rounded-xl bg-sky-600 text-white flex items-center justify-center shrink-0 font-bold text-xs';
                icon.textContent = 'WAIT';
                title.textContent = 'Payment Submitted — Awaiting Admin Verification';
                badge.className = 'px-2 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-sky-500/20 text-sky-700 dark:text-sky-300';
                badge.textContent = `${userRec.paymentMethod || 'Payment'} Ref: ${userRec.paymentReference || 'Submitted'}`;
                desc.textContent = 'Your payment reference has been synced to Server. An administrator will verify and activate your account shortly.';
                openBtn.classList.remove('hidden');
                openBtn.textContent = 'Update Payment Ref';

                if (state.showPaymentPanelManual) {
                    payPanel.classList.remove('hidden');
                    closeBtn.classList.remove('hidden');
                    payTag.textContent = 'PAYMENT VERIFICATION PENDING';
                    payTitle.textContent = 'Update Your GCash or PayPal Payment Reference';
                } else {
                    payPanel.classList.add('hidden');
                }
                return { isLocked: true };
            }

            // Expired 7-day trial
            banner.className = 'rounded-2xl border border-wg-500/50 bg-wg-500/10 p-4 sm:p-5 shadow-sm flex flex-col sm:flex-row sm:items-center justify-between gap-4';
            icon.className = 'w-10 h-10 rounded-xl bg-wg-600 text-white flex items-center justify-center shrink-0 font-bold text-xs';
            icon.textContent = 'END';
            title.textContent = '7-Day Free Trial Expired';
            badge.className = 'px-2 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-wg-500/20 text-wg-600 dark:text-wg-400';
            badge.textContent = 'PAYMENT REQUIRED';
            desc.textContent = 'Your 7-day trial has ended. Please pay via GCash (0968-7042-059) or PayPal below to reactivate your VPN tunnel.';
            openBtn.classList.add('hidden');

            payPanel.classList.remove('hidden');
            closeBtn.classList.add('hidden');
            payTag.textContent = '7-DAY TRIAL ENDED';
            payTitle.textContent = 'Your 7-Day Free Trial Has Ended — Continue with GCash or PayPal';
            return { isLocked: true };
        }

        document.getElementById('openPaymentPanelBtn').addEventListener('click', () => {
            state.showPaymentPanelManual = true;
            renderTrialAndBilling();
        });

        document.getElementById('closePaymentPanelBtn').addEventListener('click', () => {
            state.showPaymentPanelManual = false;
            renderTrialAndBilling();
        });

        document.getElementById('copyGcashBtn').addEventListener('click', () => {
            copyToClipboard('0968-7042-059', 'GCash number 0968-7042-059 copied!');
        });

        function getPlanDurationDays(planStr) {
            const s = String(planStr || '').toLowerCase();
            if (s.includes('365') || s.includes('yearly') || s.includes('1 year') || s.includes('1,499')) return 365;
            if (s.includes('90') || s.includes('quarterly') || s.includes('499')) return 90;
            return 30;
        }

        async function runPaymentClarificationEngine(targetUsername = null) {
            const activated = [];
            for (const user of state.users) {
                if (user.role === 'admin') continue;
                if (targetUsername && user.username !== targetUsername) continue;
                if (user.subscriptionStatus !== 'pending' || !user.paymentReference) continue;

                const submittedRef = String(user.paymentReference).trim().toLowerCase();
                const userMethod = String(user.paymentMethod || '').toLowerCase();

                const matchedAuthRef = state.authenticatedRefs.find(r => {
                    if (r.status !== 'unused') return false;
                    const refMatch = String(r.referenceNumber || '').trim().toLowerCase() === submittedRef;
                    if (!refMatch) return false;
                    if (r.method && r.method !== 'Any') {
                        return userMethod.includes(r.method.toLowerCase());
                    }
                    return true;
                });

                if (matchedAuthRef) {
                    const chosenPlan = (matchedAuthRef.plan && matchedAuthRef.plan !== 'auto')
                        ? matchedAuthRef.plan
                        : (user.paymentPlan || user.paymentMethod || 'Monthly (30 Days)');
                    const days = getPlanDurationDays(chosenPlan);

                    user.subscriptionStatus = 'active';
                    user.paidUntil = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
                    matchedAuthRef.status = 'matched';
                    matchedAuthRef.matchedUsername = user.username;
                    matchedAuthRef.matchedAt = new Date().toISOString();
                    matchedAuthRef.activatedDays = days;

                    activated.push({ username: user.username, days, plan: chosenPlan, ref: matchedAuthRef.referenceNumber });

                    if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) {
                        await syncToGoogleSheets('upsertUser', user, true);
                    }
                }
            }
            if (activated.length > 0) {
                saveStateToStorage();
            }
            return activated;
        }

        document.getElementById('paymentSubmitForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const userRec = getCurrentUserRecord();
            if (!userRec) return;
            const method = document.getElementById('payMethodSelect').value;
            const plan = document.getElementById('payPlanSelect').value;
            const ref = document.getElementById('payReferenceInput').value.trim();
            if (!ref) {
                showToast('Please enter your payment reference number', 'error');
                return;
            }
            userRec.subscriptionStatus = 'pending';
            userRec.paymentMethod = `${method} (${plan})`;
            userRec.paymentPlan = plan;
            userRec.paymentReference = ref;
            state.showPaymentPanelManual = false;
            saveStateToStorage();

            // Run Clarification Engine immediately in case Admin already registered this authenticated reference number
            const activated = await runPaymentClarificationEngine(userRec.username);
            if (activated.length > 0) {
                e.target.reset();
                renderAll();
                showToast(`Reference verified! Your ${activated[0].plan} (${activated[0].days} days) plan is now ACTIVE!`, 'success');
                return;
            }

            if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) {
                await syncToGoogleSheets('upsertUser', userRec, true);
            }
            e.target.reset();
            renderDashboard();
            showToast(`Payment reference submitted via ${method}. Awaiting Admin reference clarification.`, 'info');
        });

        function renderDashboard() {
            const billingState = renderTrialAndBilling();
            const tunnel = getSelectedTunnel();
            if (!tunnel) return;
            if (billingState.isLocked && tunnel.active) {
                tunnel.active = false;
                tunnel.activatedAt = null;
            }
            document.getElementById('dashTunnelName').textContent = tunnel.name;
            document.getElementById('dashAddressBadge').textContent = tunnel.interface.address || 'No Address';
            document.getElementById('dashPubKey').textContent = tunnel.interface.publicKey || 'Invalid Private Key';
            document.getElementById('dashPrivKey').textContent = state.revealPrivateKey
                ? tunnel.interface.privateKey
                : '••••••••••••••••••••••••••••••••••••••••••••';
            document.getElementById('dashListenPort').textContent = tunnel.interface.listenPort || 'random';
            document.getElementById('dashFwMark').textContent = tunnel.interface.fwMark || 'off';
            document.getElementById('dashDns').textContent = tunnel.interface.dns || 'none';
            document.getElementById('dashMtu').textContent = tunnel.interface.mtu || 'auto';

            const statusBadge = document.getElementById('dashStatusBadge');
            const statusSub = document.getElementById('dashTunnelSub');
            const pulseRing = document.getElementById('dashPulseRing');
            const shieldIcon = document.getElementById('dashShieldIcon');
            const toggleBtn = document.getElementById('toggleTunnelBtn');

            if (tunnel.active) {
                statusBadge.className = 'inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30';
                statusBadge.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-emerald-500"></span> Active`;
                statusSub.textContent = `Encrypted WireGuard tunnel active • Listening on UDP/${tunnel.interface.listenPort || 'auto'}`;
                pulseRing.classList.remove('hidden');
                shieldIcon.classList.remove('text-slate-400');
                shieldIcon.classList.add('text-emerald-500');

                toggleBtn.className = 'w-full sm:w-auto px-6 py-3 rounded-xl font-semibold text-sm flex items-center justify-center gap-2.5 transition-all duration-200 shadow-md bg-wg-600 hover:bg-wg-700 text-white focus:outline-none focus:ring-2 focus:ring-wg-500';
                toggleBtn.innerHTML = `<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636"/></svg> Deactivate Tunnel`;
            } else {
                statusBadge.className = 'inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400';
                statusBadge.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-slate-400"></span> Inactive`;
                statusSub.textContent = 'Interface down • Click Activate to bring up tunnel';
                pulseRing.classList.add('hidden');
                shieldIcon.classList.add('text-slate-400');
                shieldIcon.classList.remove('text-emerald-500');

                toggleBtn.className = 'w-full sm:w-auto px-6 py-3 rounded-xl font-semibold text-sm flex items-center justify-center gap-2.5 transition-all duration-200 shadow-md bg-emerald-600 hover:bg-emerald-700 text-white focus:outline-none focus:ring-2 focus:ring-emerald-500';
                toggleBtn.innerHTML = `<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z"/></svg> Activate Tunnel`;
            }

            // Totals
            const totalRx = tunnel.peers.reduce((acc, p) => acc + p.rxBytes, 0);
            const totalTx = tunnel.peers.reduce((acc, p) => acc + p.txBytes, 0);
            document.getElementById('dashTotalRx').textContent = formatBytes(totalRx);
            document.getElementById('dashTotalTx').textContent = formatBytes(totalTx);

            const latest = tunnel.history[tunnel.history.length - 1] || { rx: 0, tx: 0 };
            document.getElementById('dashRxRate').textContent = formatRate(latest.rx);
            document.getElementById('dashTxRate').textContent = formatRate(latest.tx);

            // Peers Grid
            document.getElementById('dashPeerCount').textContent = tunnel.peers.length;
            const peersGrid = document.getElementById('dashPeersGrid');
            if (tunnel.peers.length === 0) {
                peersGrid.innerHTML = `
                    <div class="md:col-span-2 p-8 text-center rounded-2xl border border-dashed border-slate-300 dark:border-slate-700 text-slate-500 dark:text-slate-400 text-sm">
                        No peers configured for this interface yet. Switch to the Config Editor to add a peer.
                    </div>`;
            } else {
                peersGrid.innerHTML = tunnel.peers.map((peer, idx) => {
                    const allowedBadges = (peer.allowedIPs || '').split(',').map(s => s.trim()).filter(Boolean)
                        .map(ip => `<span class="px-2 py-0.5 rounded-md bg-cyan-500/10 text-cyan-700 dark:text-cyan-400 font-mono text-[11px] border border-cyan-500/20">${escapeHtml(ip)}</span>`)
                        .join('');
                    return `
                        <div class="bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 p-5 shadow-sm space-y-3.5">
                            <div class="flex items-start justify-between gap-2">
                                <div class="min-w-0">
                                    <div class="flex items-center gap-2">
                                        <span class="text-xs font-semibold uppercase tracking-wider text-amber-600 dark:text-amber-400">Peer #${idx + 1}</span>
                                        ${peer.presharedKey ? `<span class="px-1.5 py-0.5 rounded text-[10px] font-mono bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">PSK</span>` : ''}
                                    </div>
                                    <div class="font-mono text-xs text-slate-700 dark:text-slate-300 truncate mt-1" title="${escapeHtml(peer.publicKey)}">${escapeHtml(peer.publicKey)}</div>
                                </div>
                                <button class="copy-peer-key p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-500 dark:text-slate-300 shrink-0" data-key="${escapeHtml(peer.publicKey)}" title="Copy Peer Public Key">
                                    <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/></svg>
                                </button>
                            </div>

                            <div class="grid grid-cols-2 gap-2.5 text-xs">
                                <div>
                                    <span class="text-slate-500 dark:text-slate-400 block">Endpoint</span>
                                    <span class="font-mono text-slate-800 dark:text-slate-200">${escapeHtml(peer.endpoint || '(none)')}</span>
                                </div>
                                <div>
                                    <span class="text-slate-500 dark:text-slate-400 block">Latest Handshake</span>
                                    <span class="font-mono ${tunnel.active && peer.latestHandshake ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500'}" data-handshake-peer="${peer.id}">
                                        ${tunnel.active ? formatHandshake(peer.latestHandshake) : 'Inactive'}
                                    </span>
                                </div>
                            </div>

                            <div>
                                <span class="text-xs text-slate-500 dark:text-slate-400 block mb-1.5">Allowed IPs</span>
                                <div class="flex flex-wrap gap-1.5">${allowedBadges || '<span class="text-xs text-slate-400">(none)</span>'}</div>
                            </div>

                            <div class="pt-2.5 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between text-xs font-mono">
                                <span class="text-slate-500 dark:text-slate-400">
                                    RX <strong class="text-emerald-600 dark:text-emerald-400" data-rx-peer="${peer.id}">${formatBytes(peer.rxBytes)}</strong> •
                                    TX <strong class="text-wg-600 dark:text-wg-400" data-tx-peer="${peer.id}">${formatBytes(peer.txBytes)}</strong>
                                </span>
                                ${peer.persistentKeepalive ? `<span class="text-[11px] text-slate-400">Keepalive: ${peer.persistentKeepalive}s</span>` : ''}
                            </div>
                        </div>
                    `;
                }).join('');

                peersGrid.querySelectorAll('.copy-peer-key').forEach(btn => {
                    btn.addEventListener('click', () => copyToClipboard(btn.dataset.key, 'Peer Public Key copied'));
                });
            }
        }

        document.getElementById('toggleTunnelBtn').addEventListener('click', () => {
            const userRec = getCurrentUserRecord();
            const trialInfo = getUserTrialInfo(userRec);
            if (trialInfo.isExpired) {
                showToast('Your 7-day trial has ended. Please pay via GCash (0968-7042-059) or PayPal to activate your tunnel.', 'error');
                state.showPaymentPanelManual = true;
                renderTrialAndBilling();
                return;
            }
            const tunnel = getSelectedTunnel();
            tunnel.active = !tunnel.active;
            if (tunnel.active) {
                tunnel.activatedAt = Date.now();
                tunnel.peers.forEach(p => { p.latestHandshake = Date.now() - Math.floor(Math.random() * 5000); });
                showToast(`Tunnel ${tunnel.name} activated`, 'success');
            } else {
                tunnel.activatedAt = null;
                showToast(`Tunnel ${tunnel.name} deactivated`, 'info');
            }
            renderSidebar();
            renderDashboard();
            drawBandwidthCanvas();
        });

        document.getElementById('copyDashPubKey').addEventListener('click', () => {
            if (!state.currentUser || state.currentUser.role !== 'admin') {
                return;
            }
            copyToClipboard(getSelectedTunnel().interface.publicKey, 'Interface Public Key copied');
        });

        document.getElementById('revealDashPrivKey').addEventListener('click', () => {
            state.revealPrivateKey = !state.revealPrivateKey;
            renderDashboard();
        });

        // HTML5 Canvas Sparkline Graph
        const canvas = document.getElementById('bandwidthCanvas');
        const ctx = canvas.getContext('2d');
        let hoverIndex = -1;

        function resizeCanvas() {
            const rect = canvas.parentElement.getBoundingClientRect();
            const dpr = window.devicePixelRatio || 1;
            canvas.width = rect.width * dpr;
            canvas.height = rect.height * dpr;
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        }

        function drawBandwidthCanvas() {
            if (!canvas.width || !canvas.height) return;
            const tunnel = getSelectedTunnel();
            if (!tunnel) return;
            const rect = canvas.parentElement.getBoundingClientRect();
            const w = rect.width;
            const h = rect.height;
            ctx.clearRect(0, 0, w, h);

            const isDark = document.documentElement.classList.contains('dark');
            const data = tunnel.history;
            const maxVal = Math.max(100000, ...data.map(d => Math.max(d.rx, d.tx))) * 1.15;

            // Subtle horizontal grid lines
            ctx.strokeStyle = isDark ? 'rgba(148, 163, 184, 0.08)' : 'rgba(100, 116, 139, 0.12)';
            ctx.lineWidth = 1;
            for (let i = 1; i <= 3; i++) {
                const y = (h / 4) * i;
                ctx.beginPath();
                ctx.moveTo(0, y);
                ctx.lineTo(w, y);
                ctx.stroke();
            }

            const stepX = w / (data.length - 1);

            function drawSeries(key, strokeColor, fillTop, fillBottom) {
                ctx.beginPath();
                data.forEach((pt, i) => {
                    const x = i * stepX;
                    const y = h - (pt[key] / maxVal) * (h - 16) - 6;
                    if (i === 0) ctx.moveTo(x, y);
                    else ctx.lineTo(x, y);
                });
                ctx.strokeStyle = strokeColor;
                ctx.lineWidth = 2;
                ctx.stroke();

                // Area fill
                ctx.lineTo(w, h);
                ctx.lineTo(0, h);
                ctx.closePath();
                const grad = ctx.createLinearGradient(0, 0, 0, h);
                grad.addColorStop(0, fillTop);
                grad.addColorStop(1, fillBottom);
                ctx.fillStyle = grad;
                ctx.fill();
            }

            drawSeries('rx', '#10b981', 'rgba(16, 185, 129, 0.25)', 'rgba(16, 185, 129, 0.0)');
            drawSeries('tx', '#ef4444', 'rgba(239, 68, 68, 0.22)', 'rgba(239, 68, 68, 0.0)');

            // Hover indicator
            if (hoverIndex >= 0 && hoverIndex < data.length) {
                const x = hoverIndex * stepX;
                ctx.strokeStyle = isDark ? 'rgba(255,255,255,0.25)' : 'rgba(15,23,42,0.25)';
                ctx.lineWidth = 1;
                ctx.beginPath();
                ctx.moveTo(x, 0);
                ctx.lineTo(x, h);
                ctx.stroke();
            }
        }

        canvas.addEventListener('mousemove', (e) => {
            const tunnel = getSelectedTunnel();
            if (!tunnel) return;
            const rect = canvas.getBoundingClientRect();
            const x = e.clientX - rect.left;
            const idx = Math.round((x / rect.width) * (tunnel.history.length - 1));
            if (idx >= 0 && idx < tunnel.history.length) {
                hoverIndex = idx;
                const pt = tunnel.history[idx];
                const tooltip = document.getElementById('canvasTooltip');
                tooltip.textContent = `RX: ${formatRate(pt.rx)} | TX: ${formatRate(pt.tx)}`;
                tooltip.classList.remove('hidden');
                drawBandwidthCanvas();
            }
        });

        canvas.addEventListener('mouseleave', () => {
            hoverIndex = -1;
            document.getElementById('canvasTooltip').classList.add('hidden');
            drawBandwidthCanvas();
        });

        window.addEventListener('resize', () => {
            resizeCanvas();
            drawBandwidthCanvas();
        });

        // Live Simulation Tick (every 1 second)
        setInterval(() => {
            state.tunnels.forEach(tunnel => {
                if (tunnel.active) {
                    let tickRx = 0;
                    let tickTx = 0;
                    tunnel.peers.forEach(peer => {
                        const r = Math.floor(Math.random() * 180000) + 12000;
                        const t = Math.floor(Math.random() * 85000) + 6000;
                        peer.rxBytes += r;
                        peer.txBytes += t;
                        tickRx += r;
                        tickTx += t;
                        // Simulate periodic re-handshake every ~2 minutes
                        if (peer.latestHandshake && Date.now() - peer.latestHandshake > 125000) {
                            peer.latestHandshake = Date.now();
                        }
                    });
                    tunnel.history.push({ rx: tickRx, tx: tickTx });
                    if (tunnel.history.length > 40) tunnel.history.shift();
                } else {
                    tunnel.history.push({ rx: 0, tx: 0 });
                    if (tunnel.history.length > 40) tunnel.history.shift();
                }
            });
            if (state.currentUser && state.activeTab === 'dashboard') {
                const tunnel = getSelectedTunnel();
                if (!tunnel) return;
                const latest = tunnel.history[tunnel.history.length - 1];
                document.getElementById('dashRxRate').textContent = formatRate(latest.rx);
                document.getElementById('dashTxRate').textContent = formatRate(latest.tx);
                const totalRx = tunnel.peers.reduce((a, p) => a + p.rxBytes, 0);
                const totalTx = tunnel.peers.reduce((a, p) => a + p.txBytes, 0);
                document.getElementById('dashTotalRx').textContent = formatBytes(totalRx);
                document.getElementById('dashTotalTx').textContent = formatBytes(totalTx);

                tunnel.peers.forEach(peer => {
                    const hsEl = document.querySelector(`[data-handshake-peer="${peer.id}"]`);
                    const rxEl = document.querySelector(`[data-rx-peer="${peer.id}"]`);
                    const txEl = document.querySelector(`[data-tx-peer="${peer.id}"]`);
                    if (hsEl) hsEl.textContent = tunnel.active ? formatHandshake(peer.latestHandshake) : 'Inactive';
                    if (rxEl) rxEl.textContent = formatBytes(peer.rxBytes);
                    if (txEl) txEl.textContent = formatBytes(peer.txBytes);
                });

                drawBandwidthCanvas();
            }
        }, 1000);

        // =====================================================================
        // 7. TAB 2: CONFIG EDITOR ([Interface] & [Peer]) + .conf Preview
        // =====================================================================

        function generateRawConf(tunnel) {
            let lines = ['[Interface]'];
            if (tunnel.interface.privateKey) lines.push(`PrivateKey = ${tunnel.interface.privateKey}`);
            if (tunnel.interface.address) lines.push(`Address = ${tunnel.interface.address}`);
            if (tunnel.interface.listenPort) lines.push(`ListenPort = ${tunnel.interface.listenPort}`);
            if (tunnel.interface.fwMark && tunnel.interface.fwMark !== 'off') lines.push(`FwMark = ${tunnel.interface.fwMark}`);
            if (tunnel.interface.dns) lines.push(`DNS = ${tunnel.interface.dns}`);
            if (tunnel.interface.mtu) lines.push(`MTU = ${tunnel.interface.mtu}`);

            tunnel.peers.forEach(peer => {
                lines.push('');
                lines.push('[Peer]');
                if (peer.publicKey) lines.push(`PublicKey = ${peer.publicKey}`);
                if (peer.presharedKey) lines.push(`PresharedKey = ${peer.presharedKey}`);
                if (peer.endpoint) lines.push(`Endpoint = ${peer.endpoint}`);
                if (peer.allowedIPs) lines.push(`AllowedIPs = ${peer.allowedIPs}`);
                if (peer.persistentKeepalive && Number(peer.persistentKeepalive) > 0) {
                    lines.push(`PersistentKeepalive = ${peer.persistentKeepalive}`);
                }
            });
            return lines.join('\n') + '\n';
        }

        function updateConfPreview() {
            const tunnel = getSelectedTunnel();
            if (!tunnel) return;
            document.getElementById('confPreviewFilename').textContent = tunnel.fileName || `${tunnel.name}.conf`;
            document.getElementById('confPreviewCode').textContent = generateRawConf(tunnel);
        }

        function renderEditor() {
            const tunnel = getSelectedTunnel();
            if (!tunnel) return;
            document.getElementById('editIfaceName').value = tunnel.name;
            document.getElementById('editIfaceAddress').value = tunnel.interface.address || '';
            document.getElementById('editIfacePrivKey').value = tunnel.interface.privateKey || '';
            document.getElementById('editIfacePubKey').value = tunnel.interface.publicKey || 'Invalid PrivateKey';
            document.getElementById('editIfacePort').value = tunnel.interface.listenPort || '';
            document.getElementById('editIfaceFwMark').value = tunnel.interface.fwMark || '';
            document.getElementById('editIfaceDns').value = tunnel.interface.dns || '';
            document.getElementById('editIfaceMtu').value = tunnel.interface.mtu || '';

            const peersContainer = document.getElementById('editorPeersList');
            peersContainer.innerHTML = '';

            if (tunnel.peers.length === 0) {
                peersContainer.innerHTML = `
                    <div class="p-6 text-center rounded-2xl border border-dashed border-slate-300 dark:border-slate-700 text-slate-500 dark:text-slate-400 text-xs">
                        No peers yet. Click "Add Peer" to configure a remote endpoint.
                    </div>`;
            }

            tunnel.peers.forEach((peer, idx) => {
                const card = document.createElement('div');
                card.className = 'bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 p-5 shadow-sm space-y-3';
                card.innerHTML = `
                    <div class="flex items-center justify-between">
                        <span class="font-mono text-xs font-bold text-amber-600 dark:text-amber-400">[Peer] #${idx + 1}</span>
                        <button class="remove-peer-btn text-xs font-medium text-wg-600 hover:text-wg-700 dark:text-wg-400">Remove</button>
                    </div>
                    <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div class="sm:col-span-2">
                            <label class="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">PublicKey</label>
                            <input type="text" data-field="publicKey" value="${escapeHtml(peer.publicKey)}" class="peer-input w-full px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 focus:ring-2 focus:ring-wg-500 outline-none">
                        </div>
                        <div class="sm:col-span-2">
                            <label class="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">PresharedKey (Optional)</label>
                            <div class="flex gap-2">
                                <input type="text" data-field="presharedKey" value="${escapeHtml(peer.presharedKey || '')}" placeholder="Leave empty or generate..." class="peer-input flex-1 px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 focus:ring-2 focus:ring-wg-500 outline-none">
                                <button class="gen-peer-psk px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 transition-colors whitespace-nowrap">Generate PSK</button>
                            </div>
                        </div>
                        <div>
                            <label class="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">Endpoint</label>
                            <input type="text" data-field="endpoint" value="${escapeHtml(peer.endpoint || '')}" placeholder="host:51820" class="peer-input w-full px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 focus:ring-2 focus:ring-wg-500 outline-none">
                        </div>
                        <div>
                            <label class="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">PersistentKeepalive (sec)</label>
                            <input type="number" data-field="persistentKeepalive" min="0" value="${escapeHtml(peer.persistentKeepalive || '')}" placeholder="25" class="peer-input w-full px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 focus:ring-2 focus:ring-wg-500 outline-none">
                        </div>
                        <div class="sm:col-span-2">
                            <label class="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1">AllowedIPs</label>
                            <input type="text" data-field="allowedIPs" value="${escapeHtml(peer.allowedIPs || '')}" placeholder="10.0.0.2/32, 0.0.0.0/0" class="peer-input w-full px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 focus:ring-2 focus:ring-wg-500 outline-none">
                        </div>
                    </div>
                `;

                card.querySelectorAll('.peer-input').forEach(input => {
                    input.addEventListener('input', (e) => {
                        const field = e.target.dataset.field;
                        peer[field] = field === 'persistentKeepalive' ? (parseInt(e.target.value, 10) || 0) : e.target.value;
                        updateConfPreview();
                        renderDashboard();
                    });
                });

                card.querySelector('.gen-peer-psk').addEventListener('click', () => {
                    peer.presharedKey = generateWgPsk();
                    renderEditor();
                    renderDashboard();
                    showToast('Generated new PresharedKey', 'success');
                });

                card.querySelector('.remove-peer-btn').addEventListener('click', () => {
                    tunnel.peers.splice(idx, 1);
                    renderEditor();
                    renderDashboard();
                    showToast('Peer removed', 'info');
                });

                peersContainer.appendChild(card);
            });

            updateConfPreview();
        }

        // Interface Form Bindings
        document.getElementById('editIfaceName').addEventListener('input', (e) => {
            const t = getSelectedTunnel();
            t.name = e.target.value.trim() || 'wg0';
            renderSidebar();
            renderDashboard();
            updateConfPreview();
        });
        document.getElementById('editIfaceAddress').addEventListener('input', (e) => {
            getSelectedTunnel().interface.address = e.target.value;
            renderSidebar();
            renderDashboard();
            updateConfPreview();
        });
        document.getElementById('editIfacePrivKey').addEventListener('input', (e) => {
            const t = getSelectedTunnel();
            t.interface.privateKey = e.target.value.trim();
            t.interface.publicKey = derivePublicKey(t.interface.privateKey) || '';
            document.getElementById('editIfacePubKey').value = t.interface.publicKey || 'Invalid PrivateKey';
            renderDashboard();
            updateConfPreview();
        });
        document.getElementById('editGenPrivKeyBtn').addEventListener('click', () => {
            const t = getSelectedTunnel();
            t.interface.privateKey = generateWgKey();
            t.interface.publicKey = derivePublicKey(t.interface.privateKey);
            renderEditor();
            renderDashboard();
            showToast('Generated new Interface Keypair', 'success');
        });
        document.getElementById('editIfacePort').addEventListener('input', (e) => {
            getSelectedTunnel().interface.listenPort = parseInt(e.target.value, 10) || '';
            renderDashboard();
            updateConfPreview();
        });
        document.getElementById('editIfaceFwMark').addEventListener('input', (e) => {
            const t = getSelectedTunnel();
            t.interface.fwMark = e.target.value.trim();
            triggerAutoSyncConfig(t);
            renderDashboard();
            updateConfPreview();
        });
        document.getElementById('editIfaceDns').addEventListener('input', (e) => {
            const t = getSelectedTunnel();
            t.interface.dns = e.target.value.trim();
            triggerAutoSyncConfig(t);
            renderDashboard();
            updateConfPreview();
        });
        document.getElementById('editIfaceMtu').addEventListener('input', (e) => {
            const t = getSelectedTunnel();
            t.interface.mtu = parseInt(e.target.value, 10) || '';
            triggerAutoSyncConfig(t);
            renderDashboard();
            updateConfPreview();
        });

        document.getElementById('addPeerBtn').addEventListener('click', () => {
            const t = getSelectedTunnel();
            t.peers.push({
                id: 'p-' + Date.now(),
                publicKey: derivePublicKey(generateWgKey()),
                presharedKey: '',
                endpoint: '',
                allowedIPs: `10.200.0.${t.peers.length + 10}/32`,
                persistentKeepalive: 25,
                rxBytes: 0,
                txBytes: 0,
                latestHandshake: t.active ? Date.now() : null
            });
            renderEditor();
            renderDashboard();
            showToast('Added new Peer', 'success');
        });

        document.getElementById('copyConfBtn').addEventListener('click', () => {
            copyToClipboard(generateRawConf(getSelectedTunnel()), 'WireGuard .conf copied');
        });

        document.getElementById('downloadConfBtn').addEventListener('click', () => {
            const t = getSelectedTunnel();
            const blob = new Blob([generateRawConf(t)], { type: 'text/plain;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `${t.name}.conf`;
            a.click();
            URL.revokeObjectURL(url);
            showToast(`Exported ${t.name}.conf`, 'success');
        });

        document.getElementById('importConfInput').addEventListener('change', (e) => {
            const file = e.target.files[0];
            if (!file) return;
            const reader = new FileReader();
            reader.onload = (ev) => {
                const text = ev.target.result;
                const t = getSelectedTunnel();
                const lines = text.split(/\r?\n/);
                let section = null;
                let currentPeer = null;
                const newPeers = [];

                lines.forEach(raw => {
                    const line = raw.split('#')[0].trim();
                    if (!line) return;
                    if (line.toLowerCase() === '[interface]') { section = 'interface'; return; }
                    if (line.toLowerCase() === '[peer]') {
                        section = 'peer';
                        currentPeer = { id: 'p-' + Math.random().toString(36).slice(2), publicKey: '', presharedKey: '', endpoint: '', allowedIPs: '', persistentKeepalive: 0, rxBytes: 0, txBytes: 0, latestHandshake: null };
                        newPeers.push(currentPeer);
                        return;
                    }
                    const eqIdx = line.indexOf('=');
                    if (eqIdx === -1) return;
                    const key = line.slice(0, eqIdx).trim().toLowerCase();
                    const val = line.slice(eqIdx + 1).trim();

                    if (section === 'interface') {
                        if (key === 'privatekey') { t.interface.privateKey = val; t.interface.publicKey = derivePublicKey(val) || ''; }
                        if (key === 'address') t.interface.address = val;
                        if (key === 'listenport') t.interface.listenPort = parseInt(val, 10) || '';
                        if (key === 'fwmark') t.interface.fwMark = val;
                    } else if (section === 'peer' && currentPeer) {
                        if (key === 'publickey') currentPeer.publicKey = val;
                        if (key === 'presharedkey') currentPeer.presharedKey = val;
                        if (key === 'endpoint') currentPeer.endpoint = val;
                        if (key === 'allowedips') currentPeer.allowedIPs = val;
                        if (key === 'persistentkeepalive') currentPeer.persistentKeepalive = parseInt(val, 10) || 0;
                    }
                });

                t.peers = newPeers;
                renderAll();
                showToast(`Imported ${file.name} into ${t.name}`, 'success');
                e.target.value = '';
            };
            reader.readAsText(file);
        });

        // =====================================================================
        // 8. TAB 3: KEY TOOLS
        // =====================================================================

        function refreshKeyTools() {
            const priv = generateWgKey();
            document.getElementById('toolPrivKey').value = priv;
            document.getElementById('toolPubKey').value = derivePublicKey(priv);
            document.getElementById('toolPskKey').value = generateWgPsk();
        }

        document.getElementById('toolGenKeypairBtn').addEventListener('click', () => {
            const priv = generateWgKey();
            document.getElementById('toolPrivKey').value = priv;
            document.getElementById('toolPubKey').value = derivePublicKey(priv);
            showToast('New keypair generated', 'success');
        });

        document.getElementById('toolGenPskBtn').addEventListener('click', () => {
            document.getElementById('toolPskKey').value = generateWgPsk();
            showToast('New Preshared Key generated', 'success');
        });

        document.getElementById('derivePrivInput').addEventListener('input', (e) => {
            const val = e.target.value.trim();
            const out = document.getElementById('derivePubOutput');
            const msg = document.getElementById('deriveStatusMsg');
            if (!val) {
                out.value = '';
                msg.textContent = 'Waiting for valid 32-byte Base64 key...';
                msg.className = 'text-[11px] mt-1.5 text-slate-500 dark:text-slate-400';
                return;
            }
            const pub = derivePublicKey(val);
            if (pub) {
                out.value = pub;
                msg.textContent = 'Valid 32-byte WireGuard Private Key — Public Key derived.';
                msg.className = 'text-[11px] mt-1.5 text-emerald-600 dark:text-emerald-400 font-medium';
            } else {
                out.value = '';
                msg.textContent = 'Invalid key format (must be 44-char Base64 encoding 32 bytes).';
                msg.className = 'text-[11px] mt-1.5 text-wg-600 dark:text-wg-400';
            }
        });

        document.querySelectorAll('.copy-input-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const input = document.getElementById(btn.dataset.copyTarget);
                if (input && input.value) copyToClipboard(input.value, 'Key copied to clipboard');
            });
        });

        // =====================================================================
        // 9. TAB 4: INTERACTIVE wg(8) CLI TERMINAL
        // =====================================================================

        const termOutput = document.getElementById('terminalOutput');
        const termInput = document.getElementById('terminalInput');

        function appendTermLine(html) {
            const div = document.createElement('div');
            div.innerHTML = html;
            termOutput.appendChild(div);
            termOutput.scrollTop = termOutput.scrollHeight;
        }

        function initTerminalBanner() {
            termOutput.innerHTML = '';
            appendTermLine(`<span class="text-slate-400">WireGuard Interactive Shell — <span class="text-emerald-400">wireguard-tools v1.0.20260223</span></span>`);
            appendTermLine(`<span class="text-slate-500">Type <span class="text-slate-300">wg --help</span> or click a quick command chip above to begin.</span>`);
        }

        function formatWgShowInterface(t) {
            const cGreen = (s) => `<span class="text-emerald-400 font-bold">${escapeHtml(s)}</span>`;
            const cYellow = (s) => `<span class="text-amber-300 font-bold">${escapeHtml(s)}</span>`;
            const cCyan = (s) => `<span class="text-cyan-400">${escapeHtml(s)}</span>`;
            const cBold = (s) => `<span class="text-white font-semibold">${escapeHtml(s)}</span>`;

            let out = `${cGreen('interface')}: ${cGreen(t.name)}\n`;
            out += `  ${cBold('public key')}: ${escapeHtml(t.interface.publicKey || '(none)')}\n`;
            out += `  ${cBold('private key')}: (hidden)\n`;
            if (t.interface.listenPort) out += `  ${cBold('listening port')}: ${escapeHtml(t.interface.listenPort)}\n`;
            if (t.interface.fwMark && t.interface.fwMark !== 'off') out += `  ${cBold('fwmark')}: ${escapeHtml(t.interface.fwMark)}\n`;

            t.peers.forEach(p => {
                out += `\n${cYellow('peer')}: ${cYellow(p.publicKey)}\n`;
                if (p.presharedKey) out += `  ${cBold('preshared key')}: (hidden)\n`;
                if (p.endpoint) out += `  ${cBold('endpoint')}: ${escapeHtml(p.endpoint)}\n`;
                const ips = (p.allowedIPs || '(none)').split(',').map(ip => {
                    const parts = ip.trim().split('/');
                    return parts.length === 2 ? `${escapeHtml(parts[0])}${cCyan('/' + parts[1])}` : escapeHtml(ip.trim());
                }).join(', ');
                out += `  ${cBold('allowed ips')}: ${ips}\n`;
                if (t.active && p.latestHandshake) {
                    out += `  ${cBold('latest handshake')}: ${escapeHtml(formatHandshake(p.latestHandshake))}\n`;
                }
                const rxStr = formatBytes(p.rxBytes).replace(/(B|KiB|MiB|GiB)/, m => cCyan(m));
                const txStr = formatBytes(p.txBytes).replace(/(B|KiB|MiB|GiB)/, m => cCyan(m));
                out += `  ${cBold('transfer')}: ${rxStr} received, ${txStr} sent\n`;
                if (p.persistentKeepalive) {
                    out += `  ${cBold('persistent keepalive')}: every ${escapeHtml(p.persistentKeepalive)} ${cCyan('seconds')}\n`;
                }
            });
            return `<pre class="whitespace-pre-wrap leading-relaxed">${out}</pre>`;
        }

        function executeCommand(rawCmd) {
            const cmd = rawCmd.trim();
            if (!cmd) return;

            state.cliHistory.unshift(cmd);
            state.cliHistoryIndex = -1;
            appendTermLine(`<span class="text-emerald-400 font-semibold">root@aegis-vpn:~#</span> <span class="text-white">${escapeHtml(cmd)}</span>`);

            if (cmd === 'clear') {
                termOutput.innerHTML = '';
                return;
            }

            // Support simple pipe: wg genkey | wg pubkey
            if (cmd.replace(/\s+/g, ' ') === 'wg genkey | wg pubkey') {
                const priv = generateWgKey();
                appendTermLine(`<span class="text-slate-200">${escapeHtml(derivePublicKey(priv))}</span>`);
                return;
            }

            const args = cmd.split(/\s+/);
            if (args[0] !== 'wg' && args[0] !== 'wg.exe') {
                appendTermLine(`<span class="text-wg-400">bash: ${escapeHtml(args[0])}: command not found (try 'wg --help')</span>`);
                return;
            }

            const sub = args[1];
            if (!sub || sub === '--help' || sub === '-h' || sub === 'help') {
                appendTermLine(`<pre class="text-slate-300 whitespace-pre-wrap">Usage: wg &lt;cmd&gt; [&lt;args&gt;]

Available subcommands:
  show [all | interfaces | &lt;interface&gt;]  Shows the current configuration and device information
  showconf &lt;interface&gt;                   Shows the current configuration of a given WireGuard interface
  set &lt;interface&gt; listen-port &lt;port&gt;     Change the listening port of an interface
  set &lt;interface&gt; fwmark &lt;mark|off&gt;      Change the fwmark of an interface
  genkey                                 Generates a new private key and writes it to stdout
  genpsk                                 Generates a new preshared key and writes it to stdout
  pubkey &lt;private-key&gt;                   Reads a private key and writes a public key to stdout
  --version                              Shows wireguard-tools version</pre>`);
                return;
            }

            if (sub === '--version' || sub === '-v') {
                appendTermLine(`<span class="text-slate-200">wireguard-tools v1.0.20260223 - https://git.zx2c4.com/wireguard-tools/</span>`);
                return;
            }

            if (sub === 'genkey') {
                appendTermLine(`<span class="text-emerald-300 select-all">${escapeHtml(generateWgKey())}</span>`);
                return;
            }

            if (sub === 'genpsk') {
                appendTermLine(`<span class="text-cyan-300 select-all">${escapeHtml(generateWgPsk())}</span>`);
                return;
            }

            if (sub === 'pubkey') {
                const key = args[2];
                if (!key) {
                    appendTermLine(`<span class="text-wg-400">Usage: wg pubkey &lt;base64-private-key&gt;</span>`);
                    return;
                }
                const pub = derivePublicKey(key);
                if (!pub) {
                    appendTermLine(`<span class="text-wg-400">Key is not the correct length or format</span>`);
                } else {
                    appendTermLine(`<span class="text-amber-300 select-all">${escapeHtml(pub)}</span>`);
                }
                return;
            }

            if (sub === 'show') {
                const target = args[2] || 'all';
                if (target === 'interfaces') {
                    appendTermLine(`<span class="text-emerald-400">${escapeHtml(state.tunnels.map(t => t.name).join(' '))}</span>`);
                    return;
                }
                if (target === 'all') {
                    state.tunnels.forEach(t => appendTermLine(formatWgShowInterface(t)));
                    return;
                }
                const found = state.tunnels.find(t => t.name === target);
                if (!found) {
                    appendTermLine(`<span class="text-wg-400">Unable to access interface: No such device '${escapeHtml(target)}'</span>`);
                } else {
                    appendTermLine(formatWgShowInterface(found));
                }
                return;
            }

            if (sub === 'showconf') {
                const target = args[2];
                if (!target) {
                    appendTermLine(`<span class="text-wg-400">Usage: wg showconf &lt;interface&gt;</span>`);
                    return;
                }
                const found = state.tunnels.find(t => t.name === target);
                if (!found) {
                    appendTermLine(`<span class="text-wg-400">Unable to access interface: No such device '${escapeHtml(target)}'</span>`);
                } else {
                    appendTermLine(`<pre class="text-slate-300 whitespace-pre-wrap">${escapeHtml(generateRawConf(found))}</pre>`);
                }
                return;
            }

            if (sub === 'set') {
                const target = args[2];
                const param = args[3];
                const val = args[4];
                const found = state.tunnels.find(t => t.name === target);
                if (!found) {
                    appendTermLine(`<span class="text-wg-400">Unable to access interface: No such device '${escapeHtml(target || '')}'</span>`);
                    return;
                }
                if (param === 'listen-port' && val) {
                    const port = parseInt(val, 10);
                    if (isNaN(port) || port < 1 || port > 65535) {
                        appendTermLine(`<span class="text-wg-400">Invalid listen-port: ${escapeHtml(val)}</span>`);
                        return;
                    }
                    found.interface.listenPort = port;
                    renderAll();
                    appendTermLine(`<span class="text-emerald-400">Updated ${escapeHtml(found.name)} listen-port to ${port} (synced with GUI).</span>`);
                    showToast(`CLI updated ${found.name} port to ${port}`, 'success');
                    return;
                }
                if (param === 'fwmark' && val) {
                    found.interface.fwMark = val === 'off' ? '' : val;
                    renderAll();
                    appendTermLine(`<span class="text-emerald-400">Updated ${escapeHtml(found.name)} fwmark to ${escapeHtml(val)} (synced with GUI).</span>`);
                    return;
                }
                appendTermLine(`<span class="text-wg-400">Usage: wg set &lt;interface&gt; [listen-port &lt;port&gt; | fwmark &lt;mark|off&gt;]</span>`);
                return;
            }

            appendTermLine(`<span class="text-wg-400">Invalid subcommand: '${escapeHtml(sub)}'. Try 'wg --help'.</span>`);
        }

        termInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                executeCommand(termInput.value);
                termInput.value = '';
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                if (state.cliHistoryIndex < state.cliHistory.length - 1) {
                    state.cliHistoryIndex++;
                    termInput.value = state.cliHistory[state.cliHistoryIndex];
                }
            } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                if (state.cliHistoryIndex > 0) {
                    state.cliHistoryIndex--;
                    termInput.value = state.cliHistory[state.cliHistoryIndex];
                } else {
                    state.cliHistoryIndex = -1;
                    termInput.value = '';
                }
            }
        });

        document.querySelectorAll('.cli-chip').forEach(chip => {
            chip.addEventListener('click', () => {
                executeCommand(chip.dataset.cmd);
                termInput.focus();
            });
        });

        document.getElementById('clearTerminalBtn').addEventListener('click', () => {
            termOutput.innerHTML = '';
            termInput.focus();
        });

        // =====================================================================
        // 10. INITIALIZATION
        // =====================================================================
        // 9.5 MULTI-CONFIG (.conf) MANAGER & ADMIN PANEL RENDERING
        // =====================================================================

        function parseConfText(text, ownerUsername, fileName) {
            const ifaceName = fileName.replace(/\.conf$/i, '').replace(/[^a-zA-Z0-9_-]/g, '') || 'wg0';
            const priv = generateWgKey();
            const tunnel = {
                id: 'cfg-' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36),
                ownerUsername,
                fileName: fileName.endsWith('.conf') ? fileName : `${fileName}.conf`,
                name: ifaceName,
                active: false,
                activatedAt: null,
                updatedAt: new Date().toISOString(),
                interface: { privateKey: priv, publicKey: derivePublicKey(priv), address: '', listenPort: '', fwMark: '', dns: '', mtu: '' },
                peers: [],
                history: Array.from({ length: 40 }, () => ({ rx: 0, tx: 0 }))
            };
            let section = null;
            let currentPeer = null;
            text.split(/\r?\n/).forEach(raw => {
                const line = raw.split('#')[0].trim();
                if (!line) return;
                if (line.toLowerCase() === '[interface]') { section = 'interface'; return; }
                if (line.toLowerCase() === '[peer]') {
                    section = 'peer';
                    currentPeer = { id: 'p-' + Math.random().toString(36).slice(2), publicKey: '', presharedKey: '', endpoint: '', allowedIPs: '', persistentKeepalive: 0, rxBytes: 0, txBytes: 0, latestHandshake: null };
                    tunnel.peers.push(currentPeer);
                    return;
                }
                const eqIdx = line.indexOf('=');
                if (eqIdx === -1) return;
                const key = line.slice(0, eqIdx).trim().toLowerCase();
                const val = line.slice(eqIdx + 1).trim();
                if (section === 'interface') {
                    if (key === 'privatekey') { tunnel.interface.privateKey = val; tunnel.interface.publicKey = derivePublicKey(val) || ''; }
                    if (key === 'address') tunnel.interface.address = val;
                    if (key === 'listenport') tunnel.interface.listenPort = parseInt(val, 10) || '';
                    if (key === 'fwmark') tunnel.interface.fwMark = val;
                    if (key === 'dns') tunnel.interface.dns = val;
                    if (key === 'mtu') tunnel.interface.mtu = parseInt(val, 10) || '';
                } else if (section === 'peer' && currentPeer) {
                    if (key === 'publickey') currentPeer.publicKey = val;
                    if (key === 'presharedkey') currentPeer.presharedKey = val;
                    if (key === 'endpoint') currentPeer.endpoint = val;
                    if (key === 'allowedips') currentPeer.allowedIPs = val;
                    if (key === 'persistentkeepalive') currentPeer.persistentKeepalive = parseInt(val, 10) || 0;
                }
            });
            return tunnel;
        }

        function renderMultiConfigManager() {
            const grid = document.getElementById('multiConfigGrid');
            if (!grid || !state.currentUser) return;
            const list = getVisibleTunnels();
            grid.innerHTML = list.map(t => {
                const isSelected = t.id === state.selectedTunnelId;
                return `
                    <div class="bg-white dark:bg-slate-900 rounded-2xl border ${isSelected ? 'border-wg-500 ring-1 ring-wg-500/40' : 'border-slate-200 dark:border-slate-800'} p-5 shadow-sm flex flex-col justify-between gap-4">
                        <div class="space-y-2">
                            <div class="flex items-start justify-between gap-2">
                                <div class="min-w-0">
                                    <div class="font-mono text-sm font-bold truncate text-slate-900 dark:text-white">${escapeHtml(t.fileName || t.name + '.conf')}</div>
                                    <div class="text-[11px] font-mono text-slate-500">Interface: ${escapeHtml(t.name)} • ${t.peers.length} peer(s)</div>
                                </div>
                                <span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold ${t.active ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-slate-200 dark:bg-slate-800 text-slate-500'}">
                                    ${t.active ? 'UP' : 'DOWN'}
                                </span>
                            </div>
                            <div class="text-xs font-mono text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-950 px-3 py-2 rounded-lg border border-slate-200/70 dark:border-slate-800 truncate">
                                ${escapeHtml(t.interface.address || 'No Address')} • UDP/${escapeHtml(t.interface.listenPort || 'auto')}
                            </div>
                        </div>
                        <div class="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100 dark:border-slate-800">
                            <button class="mc-select-btn px-2.5 py-1.5 rounded-lg text-xs font-semibold ${isSelected ? 'bg-wg-600 text-white' : 'bg-slate-100 dark:bg-slate-800 hover:bg-wg-600 hover:text-white'} transition-colors" data-id="${t.id}">
                                ${isSelected ? 'Active View' : 'Select'}
                            </button>
                            <button class="mc-rename-btn px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700" data-id="${t.id}">Rename</button>
                            <button class="mc-dup-btn px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700" data-id="${t.id}">Duplicate</button>
                            <button class="mc-dl-btn px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700" data-id="${t.id}">Export</button>
                            <button class="mc-del-btn ml-auto px-2.5 py-1.5 rounded-lg text-xs font-medium text-wg-600 hover:bg-wg-50 dark:hover:bg-wg-900/20" data-id="${t.id}">Delete</button>
                        </div>
                    </div>
                `;
            }).join('');

            grid.querySelectorAll('.mc-select-btn').forEach(b => b.addEventListener('click', () => {
                state.selectedTunnelId = b.dataset.id;
                renderAll();
                showToast('Switched active .conf profile', 'info');
            }));
            grid.querySelectorAll('.mc-rename-btn').forEach(b => b.addEventListener('click', () => {
                const t = state.tunnels.find(x => x.id === b.dataset.id);
                if (!t) return;
                const newName = prompt('Enter new .conf file name:', t.fileName || `${t.name}.conf`);
                if (newName && newName.trim()) {
                    t.fileName = newName.trim().endsWith('.conf') ? newName.trim() : `${newName.trim()}.conf`;
                    t.name = t.fileName.replace(/\.conf$/i, '');
                    triggerAutoSyncConfig(t);
                    renderAll();
                    showToast(`Renamed to ${t.fileName}`, 'success');
                }
            }));
            grid.querySelectorAll('.mc-dup-btn').forEach(b => b.addEventListener('click', () => {
                const t = state.tunnels.find(x => x.id === b.dataset.id);
                if (!t) return;
                const copy = JSON.parse(JSON.stringify(t));
                copy.id = 'cfg-' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
                copy.name = `${t.name}-copy`;
                copy.fileName = `${copy.name}.conf`;
                copy.active = false;
                state.tunnels.push(copy);
                triggerAutoSyncConfig(copy);
                renderAll();
                showToast(`Duplicated as ${copy.fileName}`, 'success');
            }));
            grid.querySelectorAll('.mc-dl-btn').forEach(b => b.addEventListener('click', () => {
                const t = state.tunnels.find(x => x.id === b.dataset.id);
                if (!t) return;
                const blob = new Blob([generateRawConf(t)], { type: 'text/plain;charset=utf-8' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = t.fileName || `${t.name}.conf`;
                a.click();
                URL.revokeObjectURL(url);
            }));
            grid.querySelectorAll('.mc-del-btn').forEach(b => b.addEventListener('click', () => {
                if (getVisibleTunnels().length <= 1) {
                    showToast('Cannot delete your last remaining .conf profile', 'error');
                    return;
                }
                const id = b.dataset.id;
                state.tunnels = state.tunnels.filter(x => x.id !== id);
                saveStateToStorage();
                if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) {
                    syncToGoogleSheets('deleteConfig', { id }, true);
                }
                renderAll();
                showToast('Deleted .conf profile', 'info');
            }));
        }

        document.getElementById('mcCreateBlankBtn').addEventListener('click', () => document.getElementById('newTunnelBtn').click());
        document.getElementById('mcCreateTemplateBtn').addEventListener('click', () => {
            if (!state.currentUser) return;
            const idx = getVisibleTunnels().length;
            const t = createSampleTunnel(state.currentUser.username, `wg${idx}-fulltunnel.conf`, `wg${idx}-fulltunnel`, `10.99.${idx}.2/32`, 51820 + idx, false, 'vpn.example.com:51820');
            state.tunnels.push(t);
            state.selectedTunnelId = t.id;
            triggerAutoSyncConfig(t);
            renderAll();
            showToast(`Created ${t.fileName} from template`, 'success');
        });
        document.getElementById('mcMultiUploadInput').addEventListener('change', (e) => {
            const files = Array.from(e.target.files || []);
            if (!files.length || !state.currentUser) return;
            let loaded = 0;
            files.forEach(file => {
                const reader = new FileReader();
                reader.onload = (ev) => {
                    const parsed = parseConfText(ev.target.result, state.currentUser.username, file.name);
                    state.tunnels.push(parsed);
                    state.selectedTunnelId = parsed.id;
                    triggerAutoSyncConfig(parsed);
                    loaded++;
                    if (loaded === files.length) {
                        renderAll();
                        showToast(`Imported ${loaded} .conf file(s)`, 'success');
                    }
                };
                reader.readAsText(file);
            });
            e.target.value = '';
        });
        document.getElementById('mcExportAllBtn').addEventListener('click', () => {
            const list = getVisibleTunnels();
            const combined = list.map(t => `# ===== ${t.fileName || t.name + '.conf'} =====\n${generateRawConf(t)}`).join('\n');
            const blob = new Blob([combined], { type: 'text/plain;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `aegisvpn-${state.currentUser.username}-all-configs.conf`;
            a.click();
            URL.revokeObjectURL(url);
            showToast(`Exported ${list.length} .conf profiles`, 'success');
        });

        // Admin Panel Sub-tabs & Rendering
        document.querySelectorAll('.admin-sub-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const sub = btn.dataset.adminSub;
                document.querySelectorAll('.admin-sub-btn').forEach(b => {
                    const active = b.dataset.adminSub === sub;
                    b.className = `admin-sub-btn px-3.5 py-2 rounded-xl text-xs font-semibold transition-all ${
                        active ? 'bg-wg-600 text-white' : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300'
                    }`;
                });
                document.querySelectorAll('.admin-sub-panel').forEach(p => p.classList.toggle('hidden', p.id !== `admin-sub-${sub}`));
            });
        });

        function renderSyncLogs() {
            const tbody = document.getElementById('syncLogsTableBody');
            if (!tbody) return;
            if (state.syncLogs.length === 0) {
                tbody.innerHTML = `<tr><td colspan="4" class="px-4 py-6 text-center text-slate-500">No synchronization activity yet.</td></tr>`;
                return;
            }
            tbody.innerHTML = state.syncLogs.map(log => `
                <tr>
                    <td class="px-4 py-2.5 text-slate-500">${escapeHtml(log.timestamp)}</td>
                    <td class="px-4 py-2.5 font-semibold">${escapeHtml(log.action)}</td>
                    <td class="px-4 py-2.5">
                        <span class="px-2 py-0.5 rounded text-[10px] font-bold ${log.status === 'OK' ? 'bg-emerald-500/15 text-emerald-500' : 'bg-wg-500/15 text-wg-500'}">${escapeHtml(log.status)}</span>
                    </td>
                    <td class="px-4 py-2.5 text-slate-600 dark:text-slate-300">${escapeHtml(log.details)}</td>
                </tr>
            `).join('');
        }

        function renderAdminPanel() {
            if (!state.currentUser || state.currentUser.role !== 'admin') return;

            // 1. Users Table
            const uBody = document.getElementById('adminUsersTableBody');
            uBody.innerHTML = state.users.map(u => {
                const count = state.tunnels.filter(t => t.ownerUsername === u.username).length;
                const tInfo = getUserTrialInfo(u);
                let subBadgeHtml = '';
                if (tInfo.status === 'admin') {
                    subBadgeHtml = `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">UNLIMITED</span>`;
                } else if (tInfo.status === 'active') {
                    subBadgeHtml = `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">PAID (${tInfo.daysLeft}d)</span>`;
                } else if (tInfo.status === 'pending') {
                    subBadgeHtml = `<div class="space-y-0.5"><span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-sky-500/15 text-sky-600 dark:text-sky-400">PENDING</span><div class="text-[10px] font-mono text-slate-500 truncate max-w-[140px]" title="${escapeHtml(u.paymentMethod + ' — ' + u.paymentReference)}">${escapeHtml(u.paymentMethod || '')}: ${escapeHtml(u.paymentReference || '')}</div></div>`;
                } else if (tInfo.status === 'trial') {
                    subBadgeHtml = `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">TRIAL (${tInfo.daysLeft}d ${tInfo.hoursLeft}h)</span>`;
                } else {
                    subBadgeHtml = `<span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-wg-500/15 text-wg-600 dark:text-wg-400">EXPIRED</span>`;
                }
                return `
                    <tr>
                        <td class="px-4 py-3 font-mono font-semibold">${escapeHtml(u.username)}</td>
                        <td class="px-4 py-3 text-slate-500">${escapeHtml(u.email)}</td>
                        <td class="px-4 py-3">
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold uppercase ${u.role === 'admin' ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400' : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-300'}">${escapeHtml(u.role)}</span>
                        </td>
                        <td class="px-4 py-3">${subBadgeHtml}</td>
                        <td class="px-4 py-3 font-mono">
                            <div class="flex items-center gap-1.5">
                                <span class="truncate max-w-[140px] text-[11px] text-slate-500" title="${escapeHtml(u.passwordHash)}">${escapeHtml(u.passwordHash)}</span>
                                <button class="copy-hash-btn text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200" data-hash="${escapeHtml(u.passwordHash)}">Copy</button>
                            </div>
                        </td>
                        <td class="px-4 py-3 font-mono">${count}</td>
                        <td class="px-4 py-3 text-slate-500">${escapeHtml((u.createdAt || '').slice(0, 10))}</td>
                        <td class="px-4 py-3 text-right space-x-1 whitespace-nowrap">
                            ${u.role !== 'admin' ? `<button class="adm-approve-pay px-2 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-[11px]" data-id="${u.id}">Approve +30d</button>` : ''}
                            ${u.role !== 'admin' ? `<button class="adm-expire-trial px-2 py-1 rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 hover:bg-amber-500/25 text-[11px]" data-id="${u.id}">Expire</button>` : ''}
                            <button class="adm-reset-pw px-2 py-1 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 text-[11px]" data-id="${u.id}">Reset PW</button>
                            <button class="adm-toggle-role px-2 py-1 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 text-[11px]" data-id="${u.id}">Toggle Role</button>
                            <button class="adm-del-user px-2 py-1 rounded text-wg-600 hover:bg-wg-50 dark:hover:bg-wg-900/20 text-[11px]" data-id="${u.id}">Delete</button>
                        </td>
                    </tr>
                `;
            }).join('');

            uBody.querySelectorAll('.copy-hash-btn').forEach(b => b.addEventListener('click', () => copyToClipboard(b.dataset.hash, 'HASH-ENCRYPTED hash copied')));
            uBody.querySelectorAll('.adm-approve-pay').forEach(b => b.addEventListener('click', async () => {
                const u = state.users.find(x => x.id === b.dataset.id);
                if (!u) return;
                u.subscriptionStatus = 'active';
                u.paidUntil = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
                saveStateToStorage();
                if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) await syncToGoogleSheets('upsertUser', u, true);
                renderAdminPanel();
                showToast(`Approved payment (+30 days) for ${u.username}`, 'success');
            }));
            uBody.querySelectorAll('.adm-expire-trial').forEach(b => b.addEventListener('click', async () => {
                const u = state.users.find(x => x.id === b.dataset.id);
                if (!u) return;
                u.subscriptionStatus = 'expired';
                u.trialEndsAt = new Date(Date.now() - 1000).toISOString();
                u.paidUntil = '';
                saveStateToStorage();
                if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) await syncToGoogleSheets('upsertUser', u, true);
                renderAdminPanel();
                showToast(`Marked ${u.username}'s 7-day trial as expired`, 'info');
            }));
            uBody.querySelectorAll('.adm-reset-pw').forEach(b => b.addEventListener('click', async () => {
                const u = state.users.find(x => x.id === b.dataset.id);
                if (!u) return;
                const newPw = prompt(`Enter new password for ${u.username} (will be hashed with HASH-ENCRYPTED):`);
                if (newPw && newPw.length >= 6) {
                    u.passwordHash = await sha256Hex(newPw);
                    saveStateToStorage();
                    if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) syncToGoogleSheets('upsertUser', u, true);
                    renderAdminPanel();
                    showToast(`Password reset (HASH-ENCRYPTED) for ${u.username}`, 'success');
                }
            }));
            uBody.querySelectorAll('.adm-toggle-role').forEach(b => b.addEventListener('click', () => {
                const u = state.users.find(x => x.id === b.dataset.id);
                if (!u || u.id === state.currentUser.id) {
                    showToast('Cannot change your own active admin role', 'error');
                    return;
                }
                u.role = u.role === 'admin' ? 'user' : 'admin';
                saveStateToStorage();
                if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) syncToGoogleSheets('upsertUser', u, true);
                renderAdminPanel();
                showToast(`Updated ${u.username} role to ${u.role}`, 'success');
            }));
            uBody.querySelectorAll('.adm-del-user').forEach(b => b.addEventListener('click', () => {
                const u = state.users.find(x => x.id === b.dataset.id);
                if (!u || u.id === state.currentUser.id) {
                    showToast('Cannot delete your own active account', 'error');
                    return;
                }
                state.users = state.users.filter(x => x.id !== u.id);
                saveStateToStorage();
                if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) syncToGoogleSheets('deleteUser', { id: u.id }, true);
                renderAdminPanel();
                showToast(`Deleted user ${u.username}`, 'info');
            }));

            // 2. All .conf Files Oversight
            const ownerFilter = document.getElementById('adminConfigOwnerFilter');
            const prevVal = ownerFilter.value;
            ownerFilter.innerHTML = `<option value="all">All Users</option>` + state.users.map(u => `<option value="${escapeHtml(u.username)}">${escapeHtml(u.username)}</option>`).join('');
            ownerFilter.value = prevVal || 'all';

            const filtered = ownerFilter.value === 'all' ? state.tunnels : state.tunnels.filter(t => t.ownerUsername === ownerFilter.value);
            document.getElementById('adminTotalConfigsCount').textContent = `${filtered.length} total .conf file(s)`;
            const cBody = document.getElementById('adminAllConfigsTableBody');
            cBody.innerHTML = filtered.map(t => `
                <tr>
                    <td class="px-4 py-3 font-mono font-semibold">${escapeHtml(t.ownerUsername)}</td>
                    <td class="px-4 py-3 font-mono">${escapeHtml(t.fileName || t.name + '.conf')}</td>
                    <td class="px-4 py-3 font-mono text-slate-500">${escapeHtml(t.name)} (${escapeHtml(t.interface.address || 'no IP')})</td>
                    <td class="px-4 py-3 font-mono">${t.peers.length}</td>
                    <td class="px-4 py-3"><span class="px-2 py-0.5 rounded text-[10px] font-mono ${t.active ? 'bg-emerald-500/15 text-emerald-500' : 'bg-slate-200 dark:bg-slate-800 text-slate-500'}">${t.active ? 'UP' : 'DOWN'}</span></td>
                    <td class="px-4 py-3 text-slate-500">${escapeHtml((t.updatedAt || '').slice(0, 10))}</td>
                    <td class="px-4 py-3 text-right space-x-1.5 whitespace-nowrap">
                        <button class="adm-inspect-cfg px-2 py-1 rounded bg-slate-100 dark:bg-slate-800 hover:bg-wg-600 hover:text-white text-[11px]" data-id="${t.id}">Inspect</button>
                        <button class="adm-del-cfg px-2 py-1 rounded text-wg-600 hover:bg-wg-50 dark:hover:bg-wg-900/20 text-[11px]" data-id="${t.id}">Delete</button>
                    </td>
                </tr>
            `).join('');

            cBody.querySelectorAll('.adm-inspect-cfg').forEach(b => b.addEventListener('click', () => {
                state.selectedTunnelId = b.dataset.id;
                renderAll();
                switchTab('editor');
                showToast('Loaded config into Editor', 'info');
            }));
            cBody.querySelectorAll('.adm-del-cfg').forEach(b => b.addEventListener('click', () => {
                const id = b.dataset.id;
                state.tunnels = state.tunnels.filter(x => x.id !== id);
                saveStateToStorage();
                if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) syncToGoogleSheets('deleteConfig', { id }, true);
                renderAll();
                showToast('Config deleted by Admin', 'info');
            }));

            // 3. Sync Settings Form
            document.getElementById('syncWebAppUrlInput').value = state.syncSettings.webAppUrl || '';
            document.getElementById('syncSecretKeyInput').value = state.syncSettings.secretKey || '';
            document.getElementById('syncAutoToggle').checked = !!state.syncSettings.autoSync;
            renderSyncLogs();

            // 4. Authenticated Reference Number (Payment Clarification Engine)
            renderAuthRefsPanel();
        }

        function renderAuthRefsPanel() {
            const pendingTbody = document.getElementById('adminPendingPaymentsTableBody');
            const authTbody = document.getElementById('adminAuthRefsTableBody');
            if (!pendingTbody || !authTbody) return;

            const pendingUsers = state.users.filter(u => u.role !== 'admin' && u.subscriptionStatus === 'pending' && u.paymentReference);
            document.getElementById('pendingPaymentsCount').textContent = `${pendingUsers.length} pending`;

            if (pendingUsers.length === 0) {
                pendingTbody.innerHTML = `<tr><td colspan="4" class="px-4 py-5 text-center text-slate-500">No pending user payment references awaiting clarification.</td></tr>`;
            } else {
                pendingTbody.innerHTML = pendingUsers.map(u => `
                    <tr>
                        <td class="px-4 py-3 font-mono font-semibold">${escapeHtml(u.username)}</td>
                        <td class="px-4 py-3 text-slate-600 dark:text-slate-300">${escapeHtml(u.paymentMethod || u.paymentPlan || 'Monthly (30 Days)')}</td>
                        <td class="px-4 py-3 font-mono font-semibold text-sky-600 dark:text-sky-400">${escapeHtml(u.paymentReference)}</td>
                        <td class="px-4 py-3"><span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">AWAITING AUTH REF MATCH</span></td>
                    </tr>
                `).join('');
            }

            document.getElementById('authRefsCount').textContent = `${state.authenticatedRefs.length} record(s)`;
            if (state.authenticatedRefs.length === 0) {
                authTbody.innerHTML = `<tr><td colspan="7" class="px-4 py-5 text-center text-slate-500">No authenticated reference numbers added yet.</td></tr>`;
            } else {
                authTbody.innerHTML = state.authenticatedRefs.map(r => `
                    <tr>
                        <td class="px-4 py-3 font-mono font-semibold">${escapeHtml(r.referenceNumber)}</td>
                        <td class="px-4 py-3 font-mono">${escapeHtml(r.method || 'Any')}</td>
                        <td class="px-4 py-3 text-slate-600 dark:text-slate-300">${escapeHtml(r.plan === 'auto' ? 'Auto (User Plan)' : r.plan)}${r.activatedDays ? ` (${r.activatedDays}d)` : ''}</td>
                        <td class="px-4 py-3">
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold ${r.status === 'matched' ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' : 'bg-sky-500/15 text-sky-600 dark:text-sky-400'}">
                                ${r.status === 'matched' ? 'MATCHED & ACTIVATED' : 'UNUSED'}
                            </span>
                        </td>
                        <td class="px-4 py-3 font-mono text-slate-500">${escapeHtml(r.matchedUsername || '—')}</td>
                        <td class="px-4 py-3 text-slate-500">${escapeHtml((r.createdAt || '').slice(0, 10))}</td>
                        <td class="px-4 py-3 text-right">
                            <button class="adm-del-authref px-2 py-1 rounded text-wg-600 hover:bg-wg-50 dark:hover:bg-wg-900/20 text-[11px]" data-id="${r.id}">Delete</button>
                        </td>
                    </tr>
                `).join('');

                authTbody.querySelectorAll('.adm-del-authref').forEach(btn => {
                    btn.addEventListener('click', () => {
                        state.authenticatedRefs = state.authenticatedRefs.filter(x => x.id !== btn.dataset.id);
                        saveStateToStorage();
                        renderAuthRefsPanel();
                        showToast('Removed authenticated reference number', 'info');
                    });
                });
            }
        }

        document.getElementById('adminAddAuthRefForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const refNum = document.getElementById('adminAuthRefInput').value.trim();
            const method = document.getElementById('adminAuthRefMethod').value;
            const plan = document.getElementById('adminAuthRefPlan').value;

            if (!refNum) {
                showToast('Please enter an authenticated reference number', 'error');
                return;
            }
            if (state.authenticatedRefs.some(r => r.referenceNumber.trim().toLowerCase() === refNum.toLowerCase())) {
                showToast('This reference number is already in the registry', 'error');
                return;
            }

            state.authenticatedRefs.unshift({
                id: 'aref-' + Date.now().toString(36),
                referenceNumber: refNum,
                method,
                plan,
                status: 'unused',
                matchedUsername: '',
                matchedAt: '',
                activatedDays: null,
                createdAt: new Date().toISOString()
            });
            saveStateToStorage();
            e.target.reset();

            const activated = await runPaymentClarificationEngine();
            renderAdminPanel();

            if (activated.length > 0) {
                const summary = activated.map(a => `${a.username} (${a.days} days)`).join(', ');
                showToast(`Reference matched & activated: ${summary}`, 'success');
            } else {
                showToast(`Saved authenticated reference "${refNum}". Will auto-activate once user submits matching ref.`, 'info');
            }
        });

        document.getElementById('runClarificationBtn').addEventListener('click', async () => {
            const activated = await runPaymentClarificationEngine();
            renderAdminPanel();
            if (activated.length > 0) {
                const summary = activated.map(a => `${a.username} (${a.days} days)`).join(', ');
                showToast(`Clarification complete! Activated: ${summary}`, 'success');
            } else {
                showToast('Clarification check complete — no new matching pending references found.', 'info');
            }
        });

        document.getElementById('adminConfigOwnerFilter').addEventListener('change', renderAdminPanel);

        document.getElementById('adminAddUserForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('adminNewUsername').value.trim();
            const email = document.getElementById('adminNewEmail').value.trim();
            const pass = document.getElementById('adminNewPassword').value;
            const role = document.getElementById('adminNewRole').value;
            if (state.users.some(u => u.username.toLowerCase() === username.toLowerCase())) {
                showToast('Username already exists', 'error');
                return;
            }
            const newUser = {
                id: 'u-' + Date.now().toString(36),
                username,
                email,
                role,
                passwordHash: await sha256Hex(pass),
                createdAt: new Date().toISOString(),
                subscriptionStatus: role === 'admin' ? 'active' : 'trial',
                trialEndsAt: role === 'admin' ? '' : new Date(Date.now() + TRIAL_DURATION_MS).toISOString(),
                paidUntil: '',
                paymentMethod: '',
                paymentReference: ''
            };
            state.users.push(newUser);
            const starter = createSampleTunnel(username, 'wg0-default.conf', 'wg0-default', '10.50.0.2/24', 51820, false, '203.0.113.50:51820');
            state.tunnels.push(starter);
            saveStateToStorage();
            if (state.syncSettings.autoSync && state.syncSettings.webAppUrl) {
                await syncToGoogleSheets('upsertUser', newUser, true);
                await syncToGoogleSheets('upsertConfig', serializeConfigForSheet(starter), true);
            }
            e.target.reset();
            renderAdminPanel();
            showToast(`Added ${role} account: ${username}`, 'success');
        });

        document.getElementById('saveSyncSettingsBtn').addEventListener('click', () => {
            state.syncSettings.webAppUrl = document.getElementById('syncWebAppUrlInput').value.trim();
            state.syncSettings.secretKey = document.getElementById('syncSecretKeyInput').value.trim();
            state.syncSettings.autoSync = document.getElementById('syncAutoToggle').checked;
            saveStateToStorage();
            updateSyncPill(state.syncSettings.webAppUrl ? 'synced' : 'local', state.syncSettings.webAppUrl ? 'Configured' : 'Local Only');
            showToast('SERVER SYNC settings saved', 'success');
        });

        document.getElementById('testSyncConnBtn').addEventListener('click', () => {
            document.getElementById('saveSyncSettingsBtn').click();
            syncToGoogleSheets('ping', {});
        });

        document.getElementById('pushAllSyncBtn').addEventListener('click', () => {
            document.getElementById('saveSyncSettingsBtn').click();
            syncToGoogleSheets('syncAll', {
                users: state.users,
                configs: state.tunnels.map(serializeConfigForSheet)
            });
        });

        document.getElementById('pullAllSyncBtn').addEventListener('click', () => {
            document.getElementById('saveSyncSettingsBtn').click();
            pullFromGoogleSheets();
        });

        document.getElementById('downloadCsvBackupBtn').addEventListener('click', () => {
            const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
            const userCsv = ['id,username,email,role,passwordHash,createdAt', ...state.users.map(u => [u.id, u.username, u.email, u.role, u.passwordHash, u.createdAt].map(esc).join(','))].join('\n');
            const cfgCsv = ['id,ownerUsername,fileName,interfaceName,active,rawConf,updatedAt', ...state.tunnels.map(t => [t.id, t.ownerUsername, t.fileName, t.name, t.active, generateRawConf(t), t.updatedAt].map(esc).join(','))].join('\n');
            const combined = `=== USERS TABLE ===\n${userCsv}\n\n=== CONFIGS TABLE ===\n${cfgCsv}\n`;
            const blob = new Blob([combined], { type: 'text/csv;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `aegisvpn-sheets-backup-${new Date().toISOString().slice(0, 10)}.csv`;
            a.click();
            URL.revokeObjectURL(url);
            showToast('Downloaded CSV backup for Server', 'success');
        });

        document.getElementById('clearSyncLogsBtn').addEventListener('click', () => {
            state.syncLogs = [];
            saveStateToStorage();
            renderSyncLogs();
        });

        document.getElementById('copyAppsScriptBtn').addEventListener('click', () => {
            const code = document.getElementById('appsScriptCodeBlock').textContent;
            copyToClipboard(code, 'Database (Code.gs) copied!');
        });

        // =====================================================================
        // 10. INITIALIZATION
        // =====================================================================

        function renderAll() {
            if (!state.currentUser) return;
            renderSidebar();
            renderDashboard();
            renderMultiConfigManager();
            renderEditor();
            renderAdminPanel();
        }

        window.addEventListener('load', async () => {
            updateThemeIcons();
            refreshKeyTools();
            initTerminalBanner();
            await loadOrSeedState();
            if (state.currentUser) {
                enterApplication();
            } else {
                showAuthPortal();
            }
            resizeCanvas();
            drawBandwidthCanvas();
        });
    })();