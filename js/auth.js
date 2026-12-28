import { auth, db } from './config.js';
import { signInWithEmailAndPassword, signOut, onAuthStateChanged } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-auth.js";
import { doc, getDoc, updateDoc, setDoc, collection, query, where, getDocs, getDocFromServer, serverTimestamp, arrayUnion, arrayRemove, limit, onSnapshot } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-firestore.js";
import { sha256Hex } from './crypto.js';
import { cleanupPush } from './push.js';

const AUTH_CACHE_KEY = 'iceberg_auth_cache_v1';
const BRUTE_FORCE_KEY = 'iceberg_bruteforce_v1';
const RATE_LIMIT_KEY = 'iceberg_ratelimit_v1';
 
const MAX_LOGIN_ATTEMPTS = 5;
const LOGIN_LOCKOUT_MS = 5 * 60 * 1000;
const CACHE_MAX_AGE = 30 * 24 * 60 * 60 * 1000;

export const authState = {
    user: null,
    userData: null,
    deviceFingerprint: null,
    deviceToken: null,
    legacyDeviceToken: null,
    currentIP: null,
    loggingIn: false,
    restoredFromCache: false
};

async function signOutAndCleanupPush() {
    // Sign out locally first. Firestore may be unavailable or rules may reject
    // token cleanup; neither condition is allowed to trap the user in the session.
    const cleanup = Promise.resolve().then(() => cleanupPush()).catch(error => {
        console.warn('[Auth] Не удалось удалить push-токен перед выходом:', error?.code || error);
    });
    await signOut(auth);
    cleanup.catch(() => {});
}

function getBruteForceState() {
    try { return JSON.parse(localStorage.getItem(BRUTE_FORCE_KEY) || '{"attempts":0,"lockedUntil":0}'); }
    catch { return { attempts: 0, lockedUntil: 0 }; }
}

function saveBruteForceState(state) {
    try { localStorage.setItem(BRUTE_FORCE_KEY, JSON.stringify(state)); } catch {}
}

function isLockedOut() {
    const s = getBruteForceState();
    if (s.lockedUntil && s.lockedUntil > Date.now()) return { locked: true, secondsLeft: Math.ceil((s.lockedUntil - Date.now()) / 1000) };
    if (s.lockedUntil && s.lockedUntil <= Date.now()) saveBruteForceState({ attempts: 0, lockedUntil: 0 });
    return { locked: false };
}

function recordFailedAttempt() {
    const s = getBruteForceState();
    s.attempts = (s.attempts || 0) + 1;
    if (s.attempts >= MAX_LOGIN_ATTEMPTS) s.lockedUntil = Date.now() + LOGIN_LOCKOUT_MS;
    saveBruteForceState(s);
    return s;
}

function resetFailedAttempts() { saveBruteForceState({ attempts: 0, lockedUntil: 0 }); }

function checkRateLimit(key, maxCount, windowMs) {
    try {
        const all = JSON.parse(localStorage.getItem(RATE_LIMIT_KEY) || '{}');
        const now = Date.now();
        const arr = (all[key] || []).filter(t => now - t < windowMs);
        if (arr.length >= maxCount) return false;
        arr.push(now);
        all[key] = arr;
        localStorage.setItem(RATE_LIMIT_KEY, JSON.stringify(all));
        return true;
    } catch { return false; }
}

function isValidEmail(email) { return typeof email === 'string' && email.length >= 5 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }
function isValidGlobalId(gid) { return typeof gid === 'string' && gid.length === 22 && /^[0-9a-zA-Z]+$/.test(gid); }
function sanitizeIdentifier(raw) { return typeof raw === 'string' ? raw.trim().replace(/\s+/g, '') : ''; }

function saveAuthCache(uid, data) {
    try { localStorage.setItem(AUTH_CACHE_KEY, JSON.stringify({ uid, data, savedAt: Date.now() })); } catch {}
}

function loadAuthCache() {
    try {
        const raw = localStorage.getItem(AUTH_CACHE_KEY);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        if (!parsed.uid || !parsed.data) return null;
        if (parsed.savedAt && (Date.now() - parsed.savedAt) > CACHE_MAX_AGE) {
            localStorage.removeItem(AUTH_CACHE_KEY); return null;
        }
        return parsed;
    } catch { return null; }
}

function clearAuthCache() { try { localStorage.removeItem(AUTH_CACHE_KEY); } catch {} }

// Remove persisted messenger collections without deleting the profile or local E2E keys.
// This prevents the offline login snapshot from repopulating lists after cache cleanup.
export function clearOfflineCollectionsCache(uid) {
    if (!uid) return;
    const cached = loadAuthCache();
    if (!cached || cached.uid !== uid || !cached.data) return;
    const data = {
        ...cached.data,
        chats: [],
        groups: [],
        channels: [],
        contacts: []
    };
    localStorage.setItem(AUTH_CACHE_KEY, JSON.stringify({
        uid,
        data,
        savedAt: Date.now()
    }));
}

async function updatePublicPresence(uid, online) {
    if (!uid) return;
    await setDoc(doc(db, 'presence', uid), {
        uid,
        online: !!online,
        activeAt: online ? Date.now() : 0,
        lastSeen: serverTimestamp(),
        updatedAt: serverTimestamp()
    }, { merge: true });
}

// Shared presence channel: clients publish a short-lived activity signal.
// A missing heartbeat automatically becomes "offline" on every receiving client.
let presenceHeartbeat = null;
let presenceLifecycleBound = false;
let presenceCurrentUid = null;

function startPresenceHeartbeat(uid) {
    if (!uid) return;
    stopPresenceHeartbeat(false);
    presenceCurrentUid = uid;

    const publish = () => {
        if (presenceCurrentUid !== uid || authState.user?.uid !== uid) return;
        if (document.visibilityState !== 'visible' || !navigator.onLine) return;
        setDoc(doc(db, 'presence', uid), {
            uid,
            online: true,
            activeAt: Date.now(),
            lastSeen: serverTimestamp(),
            updatedAt: serverTimestamp()
        }, { merge: true }).catch(error =>
            console.debug('[Presence] Heartbeat not delivered:', error?.code || error)
        );
    };

    const markInactive = () => {
        if (presenceCurrentUid !== uid) return;
        setDoc(doc(db, 'presence', uid), {
            uid,
            online: false,
            activeAt: 0,
            lastSeen: serverTimestamp(),
            updatedAt: serverTimestamp()
        }, { merge: true }).catch(() => {});
    };

    if (!presenceLifecycleBound) {
        document.addEventListener('visibilitychange', () => {
            if (document.visibilityState === 'visible' && presenceCurrentUid) {
                const currentUid = presenceCurrentUid;
                if (authState.user?.uid === currentUid) {
                    setDoc(doc(db, 'presence', currentUid), {
                        uid: currentUid, online: true, activeAt: Date.now(),
                        lastSeen: serverTimestamp(), updatedAt: serverTimestamp()
                    }, { merge: true }).catch(() => {});
                }
            } else if (presenceCurrentUid) {
                setDoc(doc(db, 'presence', presenceCurrentUid), {
                    uid: presenceCurrentUid, online: false, activeAt: 0,
                    lastSeen: serverTimestamp(), updatedAt: serverTimestamp()
                }, { merge: true }).catch(() => {});
            }
        });
        window.addEventListener('pagehide', () => {
            if (!presenceCurrentUid) return;
            setDoc(doc(db, 'presence', presenceCurrentUid), {
                uid: presenceCurrentUid, online: false, activeAt: 0,
                lastSeen: serverTimestamp(), updatedAt: serverTimestamp()
            }, { merge: true }).catch(() => {});
        });
        window.addEventListener('online', () => {
            if (presenceCurrentUid && document.visibilityState === 'visible') {
                setDoc(doc(db, 'presence', presenceCurrentUid), {
                    uid: presenceCurrentUid, online: true, activeAt: Date.now(),
                    lastSeen: serverTimestamp(), updatedAt: serverTimestamp()
                }, { merge: true }).catch(() => {});
            }
        });
        window.addEventListener('offline', () => {
            if (presenceCurrentUid) {
                setDoc(doc(db, 'presence', presenceCurrentUid), {
                    uid: presenceCurrentUid, online: false, activeAt: 0,
                    lastSeen: serverTimestamp(), updatedAt: serverTimestamp()
                }, { merge: true }).catch(() => {});
            }
        });
        presenceLifecycleBound = true;
    }

    publish();
    presenceHeartbeat = setInterval(publish, 20000);
}

function stopPresenceHeartbeat(markOffline = true) {
    if (presenceHeartbeat) {
        clearInterval(presenceHeartbeat);
        presenceHeartbeat = null;
    }
    const uid = presenceCurrentUid;
    presenceCurrentUid = null;
    if (markOffline && uid) {
        setDoc(doc(db, 'presence', uid), {
            uid, online: false, activeAt: 0,
            lastSeen: serverTimestamp(), updatedAt: serverTimestamp()
        }, { merge: true }).catch(() => {});
    }
}

let deviceSessionUnsubscribe = null;
function stopDeviceSessionWatcher() {
    if (deviceSessionUnsubscribe) { try { deviceSessionUnsubscribe(); } catch {} deviceSessionUnsubscribe = null; }
}
function startDeviceSessionWatcher(uid) {
    stopDeviceSessionWatcher();
    const token = authState.deviceToken || getPersistentDeviceToken();
    if (!uid || !token) return;
    deviceSessionUnsubscribe = onSnapshot(doc(db, 'users', uid), async snap => {
        if (!authState.user || authState.user.uid !== uid || !snap.exists()) return;
        const data = snap.data() || {};
        const revoked = (data.revokedDeviceTokens || []).includes(token);
        if (data.accountLocked === true || revoked) {
            stopDeviceSessionWatcher();
            clearAuthCache();
            authState.user = null; authState.userData = null;
            authState.restoredFromCache = false;
            window.dispatchEvent(new CustomEvent('iceberg:force-logout', {
                detail: { reason: revoked ? 'device-revoked' : 'locked' }
            }));
            try { await signOutAndCleanupPush(); } catch {}
        }
    }, error => console.warn('[Auth] Device session watcher error:', error));
}

// Один и тот же алгоритм отпечатка используется и при обычном входе,
// и при быстром восстановлении сессии. Раньше здесь использовались два
// разных хеша, поэтому уже сохранённое устройство распознавалось как новое.
function getPersistentDeviceToken() {
    const DEVICE_TOKEN_KEY = 'iceberg_device_token_v1';
    const SHARED_TOKEN_KEY = 'itglobal_shared_device_token';
    try {
        let shared = localStorage.getItem(SHARED_TOKEN_KEY);
        let legacy = localStorage.getItem(DEVICE_TOKEN_KEY);
        authState.legacyDeviceToken = legacy && /^dev_[a-f0-9]{64}$/.test(legacy) ? legacy : null;
        if (shared && /^[a-zA-Z0-9_-]{32,128}$/.test(shared)) return shared;

        // Reuse the previous Iceberg token as the ecosystem-wide token when possible,
        // preserving existing trusted-device records without forcing another 2FA.
        if (authState.legacyDeviceToken) {
            localStorage.setItem(SHARED_TOKEN_KEY, authState.legacyDeviceToken);
            return authState.legacyDeviceToken;
        }
        if (!globalThis.crypto?.getRandomValues) return null;
        const randomBytes = new Uint8Array(32);
        globalThis.crypto.getRandomValues(randomBytes);
        shared = Array.from(randomBytes, b => b.toString(16).padStart(2, '0')).join('');
        localStorage.setItem(SHARED_TOKEN_KEY, shared);
        localStorage.setItem(DEVICE_TOKEN_KEY, 'dev_' + shared);
        authState.legacyDeviceToken = 'dev_' + shared;
        return shared;
    } catch {
        return null;
    }
}

function collectDeviceInfoSync() {
    const n = navigator;
    // Physical-device hint intentionally excludes browser-specific values such as
    // userAgent and language, so Safari/Chrome/Firefox on the same phone can match.
    // This fingerprint is only a convenience hint, NOT cryptographic proof of identity.
    const raw = [
        n.platform || 'unknown-platform',
        `${screen.width}x${screen.height}`,
        `${screen.availWidth}x${screen.availHeight}`,
        n.maxTouchPoints || 0,
        n.hardwareConcurrency || 0,
        n.deviceMemory || 0
    ].join('|');
    let h1 = 2166136261;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < raw.length; i++) {
        const code = raw.charCodeAt(i);
        h1 = Math.imul(h1 ^ code, 16777619);
        h2 = Math.imul(h2 ^ code, 2246822519);
    }
    authState.deviceFingerprint = 'fp2_' + (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
    authState.deviceToken = getPersistentDeviceToken();
    return authState.deviceFingerprint;
}

export async function collectDeviceInfo() {
    collectDeviceInfoSync();
    fetch('https://api.ipify.org?format=json')
        .then(r => r.json())
        .then(d => { authState.currentIP = d.ip || 'unknown'; })
        .catch(() => { authState.currentIP = 'unknown'; });
    return { ip: authState.currentIP || 'unknown', fingerprint: authState.deviceFingerprint };
}

function waitForAuthReady(timeoutMs = 3000) {
    if (auth.currentUser) return Promise.resolve(auth.currentUser);
    return new Promise((resolve) => {
        let done = false;
        const unsub = onAuthStateChanged(auth, (u) => { if (done) return; done = true; unsub(); resolve(u); });
        setTimeout(() => { if (done) return; done = true; try { unsub(); } catch {} resolve(auth.currentUser); }, timeoutMs);
    });
}

async function isDeviceKnown(uid, profileData = null) {
    try {
        const ref = doc(db, 'users', uid);
        // Reuse the profile already fetched during this login instead of reading it twice.
        const profile = profileData || (await getDoc(ref)).data() || {};
        const devices = profile.trustedDevices || [];
        const token = authState.deviceToken;
        if (token && (profile.revokedDeviceTokens || []).includes(token)) return false;
        if (devices.some(x => x.deviceToken === token)) return true;

        // Migrate this browser's older Iceberg token to the shared IT Global token.
        const oldIndex = authState.legacyDeviceToken ? devices.findIndex(x => x.deviceToken === authState.legacyDeviceToken) : -1;
        if (oldIndex !== -1 && token) {
            const migrated = devices.map((x, i) => i === oldIndex ? { ...x, deviceToken: token, lastUsed: new Date() } : x);
            await updateDoc(ref, { trustedDevices: migrated });
            return true;
        }
        if (devices.length === 0) return false;

        // Browser tokens differ between browser profiles, but the physical-device hint
        // is intentionally browser-independent. Migrate a matching trusted phone to this
        // browser token without prompting for 2FA again.
        const fingerprintIndex = devices.findIndex(x =>
            x.fingerprint === authState.deviceFingerprint
            && x.fingerprintVersion === 2
        );
        if (fingerprintIndex !== -1) {
            const migrated = devices.map((x, i) => i === fingerprintIndex
                ? { ...x, deviceToken: token || x.deviceToken || null, lastUsed: new Date(), fingerprintVersion: 2 }
                : x);
            await updateDoc(ref, { trustedDevices: migrated });
            return true;
        }

        // Older records used browser-specific fingerprints. They cannot be safely
        // migrated automatically across browsers; a successful trusted-device 2FA
        // upgrades the record to the new browser-independent fingerprint.
        const legacyIndex = devices.findIndex(x => !x.deviceToken && x.fingerprint === authState.deviceFingerprint);
        if (legacyIndex !== -1) {
            const migrated = devices.map((x, i) => i === legacyIndex
                ? { ...x, deviceToken: token || null, fingerprint: authState.deviceFingerprint, fingerprintVersion: 2, lastUsed: new Date() }
                : x);
            await updateDoc(ref, { trustedDevices: migrated });
            return true;
        }
        return false;
    } catch (e) { return false; }
}

async function isAccountLocked(uid) {
    try {
        const userRef = doc(db, 'users', uid);
        let d = null;

        // A newly created Firebase Auth user can become visible to the auth observer
        // a moment before the corresponding Firestore profile write is readable.
        // Retry only a missing document; permission/network failures remain fail-closed.
        for (let attempt = 0; attempt < 4; attempt++) {
            d = await getDoc(userRef);
            if (d.exists()) break;
            if (attempt < 3) await new Promise(resolve => setTimeout(resolve, 250));
        }

        // Never treat a profile that remains missing as an unlocked account.
        if (!d?.exists() || d.data()?.accountLocked === true) return true;
        const token = authState.deviceToken || getPersistentDeviceToken();
        return !!token && (d.data()?.revokedDeviceTokens || []).includes(token);
    } catch (e) {
        console.error('[Auth] Could not verify account lock state:', e);
        return true;
    }
}

async function addKnownDevice(uid) {
    try {
        await updateDoc(doc(db, 'users', uid), {
            revokedDeviceTokens: arrayRemove(authState.deviceToken),
            trustedDevices: arrayUnion({
                deviceToken: authState.deviceToken || null,
                fingerprint: authState.deviceFingerprint,
                fingerprintVersion: 2,
                ip: authState.currentIP || 'unknown',
                userAgent: navigator.userAgent,
                addedAt: new Date(),
                lastUsed: new Date()
            })
        });
        return true;
    } catch (e) { return false; }
}

export async function handleAuthLogin(user, callbacks = {}) {
    const { onSuccess, onLocked, onError } = callbacks;
    try {
        await waitForAuthReady();
        // Global ID email ownership must be confirmed before any Iceberg session is opened.
        if (!user.emailVerified) {
            clearAuthCache();
            authState.user = null;
            authState.userData = null;
            await signOutAndCleanupPush();
            onError?.('Подтвердите электронную почту через письмо от Global ID, затем войдите снова.');
            return;
        }
        const cached = loadAuthCache();
        
        if (cached && cached.uid !== user.uid) {
            clearAuthCache();
        }
        // A local cache is for offline rendering only, never proof that an account is unlocked.
        // When online, always verify the current server-side account state before opening the app.

        const ud = await getDoc(doc(db, 'users', user.uid));
        const data = ud.data();

        if (!data) { await signOutAndCleanupPush(); onError?.('Профиль не найден'); return; }
        if (data.accountLocked) { onLocked?.(); return; }

        if (data.icebergAccess === false) {
            await signOutAndCleanupPush();
            onError?.('Доступ к Айсбергу для этого аккаунта отключён.');
            return;
        }
        updateDoc(doc(db, 'users', user.uid), { icebergLastLogin: serverTimestamp() }).catch(() => {});

        const deviceToken = authState.deviceToken || getPersistentDeviceToken();
        if (deviceToken && (data.revokedDeviceTokens || []).includes(deviceToken)) {
            clearAuthCache();
            await signOutAndCleanupPush();
            onError?.('Это устройство отозвано в Global ID. Удалите его из списка отозванных устройств перед повторным входом.');
            return;
        }

        // Global ID has already authenticated this Firebase session (including its
        // own 2FA). Iceberg must not issue a second code. Register a new device
        // as trusted after that successful SSO session, while preserving revocations.
        const known = await isDeviceKnown(user.uid, data);
        if (!known) {
            const saved = await addKnownDevice(user.uid);
            if (!saved) console.warn('[Auth] Не удалось сохранить доверенное устройство; вход Global ID остаётся действительным.');
        }

        updateDoc(doc(db, 'users', user.uid), {
            online: true, lastSeen: serverTimestamp(),
            currentIP: authState.currentIP || 'unknown', currentDevice: authState.deviceFingerprint
        }).catch(() => {});
        updatePublicPresence(user.uid, true).catch(error =>
            console.warn('[Presence] Не удалось включить статус:', error)
        );
        startPresenceHeartbeat(user.uid);

        authState.user = user; authState.userData = data;
        startDeviceSessionWatcher(user.uid);
        saveAuthCache(user.uid, data);
        onSuccess?.(user, data);
    } catch (e) {
        // Only permit cached rendering when the browser explicitly reports offline.
        // Permission errors, missing documents and other online failures must not bypass checks.
        const cached = !navigator.onLine ? loadAuthCache() : null;
        if (cached && cached.uid === user.uid && cached.data) {
            authState.user = user;
            authState.userData = cached.data;
            authState.restoredFromCache = true;
            onSuccess?.(user, cached.data);
            return;
        }
        onError?.(!navigator.onLine ? 'Нет подключения. Попробуйте снова после восстановления интернета.' : (e.message || 'Ошибка входа'));
    }
}

export async function refreshUserDataFromServer(uid = authState.user?.uid) {
    if (!uid || !auth.currentUser || auth.currentUser.uid !== uid) {
        throw new Error('Нет активной сессии для обновления данных Айсберга.');
    }
    // Force a server read: a stale offline profile must never be treated as current.
    const snapshot = await getDocFromServer(doc(db, 'users', uid));
    if (!snapshot.exists()) throw new Error('Профиль Айсберга не найден на сервере.');
    const data = snapshot.data() || {};
    if (data.accountLocked === true) {
        throw new Error('Аккаунт заблокирован.');
    }
    if (data.icebergAccess === false) {
        throw new Error('Доступ к Айсбергу для этого аккаунта отключён.');
    }
    authState.user = auth.currentUser;
    authState.userData = data;
    authState.restoredFromCache = false;
    saveAuthCache(uid, data);
    // bootMessenger() owns the initial list loading sequence. Do not emit
    // iceberg:user-data-updated here: the global listener would start a second
    // parallel set of Firestore reads before bootMessenger() loads the lists.
    return data;
}

async function syncUserFromServer(uid) {
    try {
        if (auth.currentUser && !auth.currentUser.emailVerified) {
            clearAuthCache();
            authState.user = null;
            authState.userData = null;
            authState.restoredFromCache = false;
            await signOutAndCleanupPush();
            window.dispatchEvent(new CustomEvent('iceberg:force-logout', {
                detail: { reason: 'email-unverified' }
            }));
            return;
        }
        const ud = await getDoc(doc(db, 'users', uid));
        if (!ud.exists()) return;
        const data = ud.data();
        if (data.accountLocked) {
            await signOutAndCleanupPush();
            window.dispatchEvent(new CustomEvent('iceberg:force-logout', { detail: { reason: 'locked' } }));
            return;
        }
        authState.userData = data; saveAuthCache(uid, data);
        window.dispatchEvent(new CustomEvent('iceberg:user-data-updated', { detail: { data } }));
        updateDoc(doc(db, 'users', uid), {
            online: true, lastSeen: serverTimestamp(),
            currentIP: authState.currentIP || 'unknown', currentDevice: authState.deviceFingerprint
        }).catch(() => {});
        updatePublicPresence(uid, true).catch(error =>
            console.warn('[Presence] Не удалось обновить статус:', error)
        );
        startPresenceHeartbeat(uid);
    } catch (e) {}
}

// ===================================================================
// ВХОД (С ЗАЩИТОЙ ОТ ЗАВИСАНИЯ FIRESTORE)
// ===================================================================
export async function login(identifier, password) {
    if (authState.loggingIn) return { success: false, error: 'Вход уже выполняется. Подождите...' };

    const lock = isLockedOut();
    if (lock.locked) return { success: false, error: `Слишком много неудачных попыток. Подожди ${lock.secondsLeft} сек.` };
    if (!checkRateLimit('login', 10, 60 * 1000)) return { success: false, error: 'Слишком часто. Подожди минуту' };

    const cleanIdentifier = sanitizeIdentifier(identifier);
    if (!cleanIdentifier || !password) return { success: false, error: 'Заполните все поля' };
    if (password.length < 6) return { success: false, error: 'Пароль минимум 6 символов' };

    authState.loggingIn = true;
    let timeoutId;
    try {
        collectDeviceInfoSync();
        collectDeviceInfo().catch(() => {});
        let email = cleanIdentifier;

        if (!cleanIdentifier.includes('@')) {
            const globalId = cleanIdentifier;
            if (!isValidGlobalId(globalId)) {
                recordFailedAttempt();
                return { success: false, error: 'Global ID должен содержать 22 латинские буквы или цифры' };
            }

            // Read only the exact Global ID document before Firebase Auth sign-in.
            // Listing /users is deliberately forbidden by Firestore Rules.
            let gidDoc;
            try {
                gidDoc = await Promise.race([
                    getDoc(doc(db, 'global_ids', globalId)),
                    new Promise((_, reject) => {
                        timeoutId = setTimeout(() => reject(new Error('GLOBAL_ID_LOOKUP_TIMEOUT')), 8000);
                    })
                ]);
            } catch (e) {
                if (e.message === 'GLOBAL_ID_LOOKUP_TIMEOUT') {
                    return { success: false, error: 'Поиск Global ID не отвечает. Проверьте интернет и правила Firestore для global_ids.' };
                }
                throw e;
            }
            if (gidDoc?.exists()) {
                const data = gidDoc.data();
                if (typeof data.email === 'string' && data.email.includes('@')) email = data.email.trim();
            }
            if (email === globalId) {
                recordFailedAttempt();
                return { success: false, error: 'Global ID не найден или Firebase Rules запрещают его поиск. Разрешите get для global_ids/{globalId} до входа.' };
            }
        } else if (!isValidEmail(cleanIdentifier)) {
            recordFailedAttempt();
            return { success: false, error: 'Неверный формат email' };
        }

        const cred = await signInWithEmailAndPassword(auth, email, password);
        resetFailedAttempts();
        return { success: true, user: cred.user };
    } catch (e) {
        let msg = 'Ошибка входа';
        if (e.code === 'auth/wrong-password') { msg = 'Неверный пароль'; recordFailedAttempt(); }
        else if (e.code === 'auth/user-not-found') { msg = 'Пользователь не найден'; recordFailedAttempt(); }
        else if (e.code === 'auth/too-many-requests') { msg = 'Слишком много попыток. Попробуйте позже.'; }
        else if (e.code === 'auth/invalid-email') { msg = 'Неверный email'; recordFailedAttempt(); }
        else if (e.code === 'auth/invalid-credential') { msg = 'Неверный Global ID/email или пароль'; recordFailedAttempt(); }
        else if (e.code === 'permission-denied' || e.code === 'firestore/permission-denied') {
            msg = 'Firebase Rules запрещают поиск Global ID. Разрешите чтение документа global_ids/{globalId} до входа.';
        } else if (e.message) msg = e.message;
        return { success: false, error: msg };
    } finally {
        if (timeoutId) clearTimeout(timeoutId);
        authState.loggingIn = false;
    }
}

export async function ensureProfile(user, profileData = {}) {
    const ref = doc(db, 'users', user.uid);
    const d = await getDoc(ref);
    if (d.exists()) return d.data();
    const globalId = profileData.globalId || '';
    const initial = {
        uid: user.uid, role: 'user', email: user.email, globalId, nickname: profileData.nickname || '@' + globalId,
        firstName: '', lastName: '', mood: '', avatar: null,
        chats: [], contacts: [], groups: [], channels: [], stories: [], trustedDevices: [],
        accountLocked: false, icebergAccess: true, autoDeleteHours: 0, createdAt: serverTimestamp()
    };
    await setDoc(ref, initial);
    if (globalId) {
        try { await setDoc(doc(db, 'global_ids', globalId), { uid: user.uid, email: user.email, createdAt: serverTimestamp() }); } catch {}
    }
    return initial;
}

export async function logout() {
    stopDeviceSessionWatcher();
    stopPresenceHeartbeat(false);
    const uid = authState.user?.uid;

    // Clear the local session immediately; remote presence is best-effort only.
    clearAuthCache();
    authState.user = null;
    authState.userData = null;
    authState.restoredFromCache = false;

    window.dispatchEvent(new CustomEvent('iceberg:force-logout', { detail: { reason: 'manual' } }));

    // Never wait for Firestore writes when the user explicitly logs out.
    if (uid) {
        updateDoc(doc(db, 'users', uid), { online: false, lastSeen: serverTimestamp() }).catch(() => {});
        updatePublicPresence(uid, false).catch(error =>
            console.warn('[Presence] Не удалось выключить статус:', error?.code || error)
        );
    }
    await signOutAndCleanupPush();
}

export function subscribeAuthState(handler) { return onAuthStateChanged(auth, handler); }

export function tryInstantRestore() {
    const cached = loadAuthCache();
    if (!cached) return null;
    const fbUser = auth.currentUser;
    if (!fbUser || fbUser.uid !== cached.uid) { if (fbUser && cached.uid !== fbUser.uid) clearAuthCache(); return null; }
    collectDeviceInfoSync();
    authState.user = fbUser; authState.userData = cached.data;
    authState.restoredFromCache = true;
    startDeviceSessionWatcher(fbUser.uid);
    return cached.data;
}

let blockCheckInterval = null;
export function startBlockCheck(uid, onBlocked, intervalMs = 30000) {
    stopBlockCheck();
    blockCheckInterval = setInterval(async () => {
        if (!authState.user || authState.user.uid !== uid) return;
        if (await isAccountLocked(uid)) { stopBlockCheck(); onBlocked?.(); await logout(); }
    }, intervalMs);
}

export function stopBlockCheck() { if (blockCheckInterval) { clearInterval(blockCheckInterval); blockCheckInterval = null; } }
