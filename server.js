// Staff Check-In — GPS geofenced (1 km) clock-in app. Node >=18, zero dependencies.
// Data is stored in DATA_FILE (use a persistent disk on your host).
// v2 hardening (2026-12-14): PIN lockouts + salted scrypt hashes, no workplace
// coordinates or who's-in data on the public API, forgotten-check-out guard,
// duplicate-punch guard, nearest-worksite selection, Helsinki-time payroll CSV,
// atomic saves with backup, manager audit log, PIN reset / deactivate / backup.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const RADIUS_M = 1000;
const MAX_SHIFT_H = 16;          // open shift older than this needs a manager fix
const DUPLICATE_WINDOW_MS = 3 * 60 * 1000;
const MAX_FAILS = 5, LOCK_MS = 15 * 60 * 1000;
const TZ = 'Europe/Helsinki';

// Opening & closing checklists (from the laminated FOH sheets, 2026-12-17).
const LISTS = [
  { id: 'opening', title: '🌅 Opening — Bar', sections: [
    { title: 'Bar', items: [
      { id: 'o1', label: "Restock wines and drinks for BOTH Sombra and Gaucho (drink papers can be found in Gaucho's bar)", note: '25–35 mins' },
      { id: 'o2', label: 'Taste and pump ALL the opened wines (red and white, also check the opened date in the back)' },
      { id: 'o3', label: 'Taste heavy cream and coconut cream' },
      { id: 'o4', label: 'Take out 2 sparkling water jugs' },
      { id: 'o5', label: 'Take out 1/2 glass Heineken and 1/2 glass Blanc tap' },
      { id: 'o6', label: 'Check all the fruits and decorations condition (change paper or prepare more if needed)' },
      { id: 'o7', label: 'Cut more straws' },
      { id: 'o8', label: 'Make sure we have the bins in the bar (2 for glasses, 1 for can, 1 for mixed, 1 metal box for bio and 1 metal box for metal)' },
      { id: 'o9', label: 'Take ice ball and make crushed ice' },
      { id: 'o10', label: 'Check the amount of mixed bottles (inform Bar server later if any of the mixed needs to be made more)' },
      { id: 'o11', label: 'Call customers that had called us and have reservations in Sombra to confirm if they book the bar or the restaurant', note: '5–10 mins' },
      { id: 'o12', label: 'Prepare water jugs for freshness as much as we needed only (5 mins before opening)' },
      { id: 'o13', label: 'Empty the ice machine water by pressing the pump thing' },
      { id: 'o14', label: 'Empty the cooler inside the wine cellar' }
    ] },
    { title: 'After opening', items: [
      { id: 'o15', label: 'Update inventory list (file can be found in ALLERGY TABLET / RESERVATION LAPTOP)' }
    ] }
  ] },
  { id: 'closing', title: '🌙 Closing — FOH', sections: [
    { title: 'Floor (Mon–Thu till 23:00 · Fri–weekend till 24:00)', items: [
      { id: 'c1', label: 'Check the cloak area and organize the hangers' },
      { id: 'c2', label: 'Take the table lamps to the charging area only 30 min before closing time' },
      { id: 'c3', label: 'Check the guest toilets to make sure all guests have left the restaurant' },
      { id: 'c4', label: 'Plug all devices to charge (Verifones, Pingis, POS tablets, allergy tablets, restaurant phone and laptop)' },
      { id: 'c5', label: 'Take checks to all opened tables (5 mins before closing or 10 mins if we have lots of customers left)' },
      { id: 'c6', label: 'Turn off the music when all the guests have gone, also from Sombra (music laptop in the dry storage next to break area)' }
    ] },
    { title: 'Bar (till 23:00 · Fri–weekend till 24:00)', items: [
      { id: 'c7', label: 'Restock soft drinks for Gaucho and Sombra according to the list provided by Bar/Sombra Server' },
      { id: 'c8', label: 'Empty all trash (cans, glass bottles, bio waste) and wash all containers carefully (BOTH Sombra and Gaucho)' }
    ] }
  ] }
];
const LIST_ITEMS = {}; LISTS.forEach(l => l.sections.forEach(s => s.items.forEach(i => { LIST_ITEMS[l.id + ':' + i.id] = i; })));
// A service day runs until 04:00 Helsinki time, so after-midnight closing
// ticks still land on the evening they belong to.
function serviceDay() {
  const now = new Date(new Date().toLocaleString('en-US', { timeZone: TZ }));
  if (now.getHours() < 4) now.setDate(now.getDate() - 1);
  const p = n => String(n).padStart(2, '0');
  return `${now.getFullYear()}-${p(now.getMonth() + 1)}-${p(now.getDate())}`;
}
const HB_SEED = (() => { try { return JSON.parse(fs.readFileSync(path.join(__dirname, 'handbook-seed.json'), 'utf8')); } catch { return []; } })();
function hbInit(db) {
  if (!db.handbook) {
    const now = new Date().toISOString();
    db.handbook = { pages: HB_SEED.map(s => ({ id: crypto.randomUUID(), title: s.title, body: s.body, v: 1, updatedAt: now, updatedBy: 'Handbook import', active: true })), reads: [] };
  }
  if (db.handbook.fixV !== 1) { const w = db.handbook.pages.find(p => p.title === 'Welcome to Gaucho'); const s = HB_SEED.find(x => x.title === 'Welcome to Gaucho'); if (w && s && w.body !== s.body) w.body = s.body; db.handbook.fixV = 1; }
  return db.handbook;
}
const INV_SEED = (() => { try { return JSON.parse(fs.readFileSync(path.join(__dirname, 'inventory-seed.json'), 'utf8')); } catch { return []; } })();
function invInit(db) {
  if (!db.inventory) {
    db.inventory = { items: INV_SEED.map(s => ({ id: crypto.randomUUID(), cat: s.cat, name: s.name, unit: s.unit, supplier: s.supplier || 'PM-JUOMA', stock: s.stock, par: s.par || 0, active: true })), movements: [] };
  }
  db.inventory.items.forEach(i => { if (!i.supplier) i.supplier = 'PM-JUOMA'; });
  if (db.inventory.parV !== 1) { const byName = {}; INV_SEED.forEach(s => { byName[s.name] = s.par || 0; }); db.inventory.items.forEach(i => { if (byName[i.name] !== undefined) i.par = byName[i.name]; }); db.inventory.parV = 1; }
  return db.inventory;
}
function dayTicks(db) {
  db.checklists = db.checklists || {};
  const day = serviceDay();
  if (!db.checklists[day]) db.checklists[day] = { opening: {}, closing: {} };
  return { day, ticks: db.checklists[day] };
}

function load() {
  try {
    const db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    if (!db.inventory && INV_SEED.length) { invInit(db); save(db); }
    if (!db.handbook && HB_SEED.length) { hbInit(db); save(db); }
    return db;
  }
  catch { return { managerPinHash: null, worksites: [], employees: [], shifts: [], audit: [] }; }
}
function save(db) {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  if (fs.existsSync(DATA_FILE)) fs.copyFileSync(DATA_FILE, DATA_FILE + '.bak');
  fs.renameSync(tmp, DATA_FILE);
}
// Salted scrypt. Format: scrypt:<saltHex>:<hashHex>. Legacy unsalted sha256
// hashes from v1 are still verified so an existing data.json keeps working.
function hashPin(pin) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(pin), salt, 32);
  return `scrypt:${salt.toString('hex')}:${hash.toString('hex')}`;
}
function verifyPin(pin, stored) {
  if (!stored || pin === undefined || pin === null) return false;
  if (stored.startsWith('scrypt:')) {
    const [, saltHex, hashHex] = stored.split(':');
    const hash = crypto.scryptSync(String(pin), Buffer.from(saltHex, 'hex'), 32);
    return crypto.timingSafeEqual(hash, Buffer.from(hashHex, 'hex'));
  }
  return crypto.createHash('sha256').update(String(pin)).digest('hex') === stored;
}
function weakPin(pin) {
  const p = String(pin);
  return /^(\d)\1+$/.test(p) || ['1234', '123456', '654321', '4321'].includes(p);
}
// In-memory lockouts (reset on restart — acceptable; scrypt still slows guessing).
const locks = new Map();
function lockedFor(key) {
  const e = locks.get(key);
  if (!e || !e.until) return 0;
  const left = e.until - Date.now();
  if (left <= 0) { locks.delete(key); return 0; }
  return Math.ceil(left / 60000);
}
function recordFail(key) {
  const e = locks.get(key) || { fails: 0, until: 0 };
  e.fails += 1;
  if (e.fails >= MAX_FAILS) { e.until = Date.now() + LOCK_MS; e.fails = 0; }
  locks.set(key, e);
}
function clearFails(key) { locks.delete(key); }
function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  return xff.length ? xff[xff.length - 1] : (req.socket.remoteAddress || 'unknown');
}

function haversineM(lat1, lon1, lat2, lon2) {
  const R = 6371000, toRad = d => d * Math.PI / 180;
  const dLat = toRad(lat2 - lat1), dLon = toRad(lon2 - lon1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return Math.round(2 * R * Math.asin(Math.sqrt(a)));
}
// Public distance is coarse (nearest 50 m) so the proximity endpoint cannot
// be used as an exact oracle to triangulate the workplace or calibrate a
// spoofed GPS position. Exact distances stay in the manager CSV/audit.
function coarseM(d){ return Math.round(d/50)*50; }
function nearestSite(db, lat, lon) {
  let best = null;
  for (const w of db.worksites) {
    const dist = haversineM(lat, lon, w.lat, w.lon);
    if (!best || dist < best.dist) best = { site: w, dist };
  }
  return best;
}
function send(res, code, obj, type = 'application/json') {
  const body = type === 'application/json' ? JSON.stringify(obj) : obj;
  res.writeHead(code, {
    'Content-Type': type + '; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}
function bodyJson(req) {
  return new Promise(resolve => {
    let data = '', tooBig = false;
    req.on('data', c => { data += c; if (data.length > 65536) tooBig = true; });
    req.on('end', () => { try { resolve(tooBig ? {} : JSON.parse(data || '{}')); } catch { resolve({}); } });
  });
}
function getManagers(db) {
  if (!Array.isArray(db.managers)) db.managers = [];
  if (!db.managers.length && db.managerPinHash) {
    db.managers.push({ id: crypto.randomUUID(), name: 'Manager', pinHash: db.managerPinHash, pinPlain: null });
  }
  return db.managers;
}
function syncLegacyPin(db) {
  const ms = getManagers(db);
  db.managerPinHash = ms.length ? ms[0].pinHash : null;
}
function randomManagerPin() {
  let p; do { p = String(crypto.randomInt(100000, 1000000)); } while (weakPin(p));
  return p;
}
function isManager(req, db) {
  const key = 'mgr:' + clientIp(req);
  const pin = req.headers['x-manager-pin'];
  const mgr = pin ? getManagers(db).find(m => verifyPin(pin, m.pinHash)) || null : null;
  if (mgr) { // a correct manager PIN always works and clears ALL manager IP
    // lockouts, so one person's typos can't lock the whole restaurant out
    for (const k of [...locks.keys()]) if (k.startsWith('mgr:')) locks.delete(k);
    return mgr;
  }
  if (lockedFor(key)) return null;
  if (pin) recordFail(key);
  return null;
}
const helsinki = new Intl.DateTimeFormat('fi-FI', {
  timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit',
  hour: '2-digit', minute: '2-digit', hour12: false,
});
function csvCell(v) {
  const s = String(v ?? '');
  return /[";\n]/.test(s) ? '"' + s.replaceAll('"', '""') + '"' : s;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const db = load();
  db.audit = db.audit || [];

  // ---------- Public API (no coordinates, no who's-in, no times) ----------
  if (url.pathname === '/api/state' && req.method === 'GET') {
    return send(res, 200, {
      setupDone: (!!db.managerPinHash || (Array.isArray(db.managers) && db.managers.length > 0)) && db.worksites.length > 0,
      hasManager: !!db.managerPinHash || (Array.isArray(db.managers) && db.managers.length > 0),
      worksiteNames: db.worksites.map(w => w.name),
      employees: db.employees.filter(e => e.active !== false && !e.deleted)
        .map(e => ({ id: e.id, name: e.name, role: e.role || '' })),
    });
  }

  if (url.pathname === '/api/proximity' && req.method === 'POST') {
    const b = await bodyJson(req);
    if (typeof b.lat !== 'number' || typeof b.lon !== 'number') return send(res, 400, { error: 'No GPS location.' });
    const near = nearestSite(db, b.lat, b.lon);
    if (!near) return send(res, 200, { setupDone: false });
    const radius = near.site.radiusM || RADIUS_M;
    return send(res, 200, { setupDone: true, siteName: near.site.name, distanceM: coarseM(near.dist), radiusM: radius, inRange: near.dist <= radius });
  }

  if (url.pathname === '/api/punch' && req.method === 'POST') {
    const b = await bodyJson(req);
    const emp = db.employees.find(e => e.id === b.employeeId);
    if (!emp || emp.deleted) return send(res, 404, { error: 'Employee not found' });
    if (emp.active === false) return send(res, 403, { error: 'This employee is deactivated. Ask your manager.' });
    const lockKey = 'emp:' + emp.id;
    if (!verifyPin(b.pin || '', emp.pinHash)) {
      if (!lockedFor(lockKey)) recordFail(lockKey);
      const locked = lockedFor(lockKey);
      if (locked) return send(res, 429, { error: `Too many wrong PINs. Try again in ${locked} min, or ask your manager.` });
      return send(res, 403, { error: 'Wrong PIN' });
    }
    clearFails(lockKey); // a correct PIN always works and clears any lockout
    if (emp.handbookOnly) return send(res, 403, { error: 'This is a handbook-only trainee account — it cannot check in or out. Ask your manager for your own staff PIN.' });
    if (typeof b.lat !== 'number' || typeof b.lon !== 'number') return send(res, 400, { error: 'No GPS location. Allow location and try again.' });
    if (typeof b.accuracy === 'number' && b.accuracy > 1000) return send(res, 400, { error: 'GPS is too imprecise right now. Step near a window or outside and try again.' });
    const near = nearestSite(db, b.lat, b.lon);
    if (!near) return send(res, 400, { error: 'No workplace set up yet. Ask your manager.' });
    const { site, dist } = near;
    const radius = site.radiusM || RADIUS_M;
    if (dist > radius) return send(res, 403, { error: `Too far from ${site.name}: about ${coarseM(dist)} m away. You must be within ${radius} m to check in/out.`, distanceM: coarseM(dist) });

    // Phone check: a device binds to the first employee who punches from it.
    // Punching for someone else on a bound phone still works, but is flagged.
    const devId = typeof b.deviceId === 'string' && b.deviceId ? b.deviceId.slice(0, 64) : null;
    let deviceFlag = null, deviceOwnerName = null;
    if (devId) {
      const owner = db.employees.find(e => Array.isArray(e.deviceIds) && e.deviceIds.includes(devId));
      if (!owner) {
        emp.deviceIds = Array.isArray(emp.deviceIds) ? emp.deviceIds : [];
        if (!emp.deviceIds.includes(devId)) {
          emp.deviceIds.push(devId);
          if (emp.deviceIds.length > 5) emp.deviceIds = emp.deviceIds.slice(-5);
        }
      } else if (owner.id !== emp.id) {
        deviceFlag = `Punched on ${owner.name}'s phone`;
        deviceOwnerName = owner.name;
      }
    }
    const deviceWarning = deviceFlag ? `This phone is registered to ${deviceOwnerName} — this punch has been flagged for the manager.` : null;

    const now = new Date();
    const want = b.action === 'in' ? 'in' : b.action === 'out' ? 'out' : null;
    const openShift = db.shifts.find(s => s.employeeId === emp.id && !s.checkOut);
    if (openShift) {
      const ageH = (now - new Date(openShift.checkIn)) / 3600000;
      if (ageH > MAX_SHIFT_H) {
        return send(res, 409, { error: `You have an open shift from ${helsinki.format(new Date(openShift.checkIn))} (forgot to check out?). Ask your manager to fix it — this punch was NOT recorded.` });
      }
      if (want === 'in') {
        return send(res, 409, { error: `You are already checked in (since ${helsinki.format(new Date(openShift.checkIn))}). Tap CHECK OUT when you leave.` });
      }
      if (now - new Date(openShift.checkIn) < DUPLICATE_WINDOW_MS) {
        return send(res, 409, { error: 'You just checked in a moment ago — duplicate punch ignored.' });
      }
      openShift.checkOut = now.toISOString();
      openShift.checkOutDistanceM = dist;
      openShift.checkOutAccuracyM = typeof b.accuracy === 'number' ? Math.round(b.accuracy) : null;
      if (deviceFlag) openShift.checkOutDeviceFlag = deviceFlag;
      save(db);
      return send(res, 200, { action: 'checked-out', at: openShift.checkOut, distanceM: coarseM(dist), name: emp.name, siteName: site.name, deviceWarning });
    }
    if (want === 'out') {
      return send(res, 409, { error: 'You are not checked in. Tap CHECK IN first.' });
    }
    const lastOut = db.shifts.filter(s => s.employeeId === emp.id && s.checkOut)
      .sort((a, z) => new Date(z.checkOut) - new Date(a.checkOut))[0];
    if (lastOut && now - new Date(lastOut.checkOut) < DUPLICATE_WINDOW_MS) {
      return send(res, 409, { error: 'You just checked out a moment ago — duplicate punch ignored.' });
    }
    const shift = {
      id: crypto.randomUUID(), employeeId: emp.id, worksiteId: site.id,
      checkIn: now.toISOString(), checkOut: null,
      checkInDistanceM: dist, checkOutDistanceM: null,
      checkInAccuracyM: typeof b.accuracy === 'number' ? Math.round(b.accuracy) : null,
      checkOutAccuracyM: null, note: '',
      deviceFlag: deviceFlag || null,
    };
    db.shifts.push(shift); save(db);
    return send(res, 200, { action: 'checked-in', at: shift.checkIn, distanceM: coarseM(dist), name: emp.name, siteName: site.name, deviceWarning });
  }

  if (url.pathname === '/api/checklists' && req.method === 'GET') {
    const { day, ticks } = dayTicks(db);
    return send(res, 200, { date: day, lists: LISTS, ticks });
  }

  if (url.pathname === '/api/checklist/tick' && req.method === 'POST') {
    const b = await bodyJson(req);
    const emp = db.employees.find(e => e.id === b.employeeId);
    if (!emp || emp.deleted) return send(res, 404, { error: 'Employee not found' });
    if (emp.active === false) return send(res, 403, { error: 'This employee is deactivated. Ask your manager.' });
    const lockKey = 'emp:' + emp.id;
    if (!verifyPin(b.pin || '', emp.pinHash)) {
      if (!lockedFor(lockKey)) recordFail(lockKey);
      const locked = lockedFor(lockKey);
      if (locked) return send(res, 429, { error: `Too many wrong PINs. Try again in ${locked} min, or ask your manager.` });
      return send(res, 403, { error: 'Wrong PIN' });
    }
    clearFails(lockKey);
    if (emp.handbookOnly) return send(res, 403, { error: 'Handbook-only accounts cannot tick the lists.' });
    if (!LIST_ITEMS[b.list + ':' + b.item]) return send(res, 400, { error: 'Unknown checklist item.' });
    const open = db.shifts.find(s => s.employeeId === emp.id && !s.checkOut);
    if (!open) return send(res, 403, { error: 'Only checked-in staff can tick the lists. Check in first.' });
    const { day, ticks } = dayTicks(db);
    if (b.done) ticks[b.list][b.item] = { by: emp.id, name: emp.name, at: new Date().toISOString() };
    else delete ticks[b.list][b.item];
    db.audit.push({ at: new Date().toISOString(), action: b.done ? 'checklist-tick' : 'checklist-untick', detail: `${emp.name} ${b.done ? 'ticked' : 'unticked'} ${b.list}:${b.item} (${day})` });
    save(db);
    return send(res, 200, { ok: true, date: day, ticks });
  }

  // A phone that started a shift can ask whether THAT shift is still open,
  // by naming the exact check-in instant it was given. Lets the on-the-clock
  // timer stop when a manager closes the shift from the dashboard.
  if (url.pathname === '/api/shift-status' && req.method === 'POST') {
    const b = await bodyJson(req);
    const s = db.shifts.find(x => x.employeeId === b.employeeId && x.checkIn === b.checkIn);
    if (!s) return send(res, 404, { error: 'Shift not found' });
    return send(res, 200, { open: !s.checkOut, checkOut: s.checkOut || null });
  }

  if (url.pathname === '/api/inventory' && req.method === 'GET') {
    const inv = invInit(db);
    return send(res, 200, { items: inv.items.filter(i => i.active !== false).map(i => ({ id: i.id, cat: i.cat, name: i.name, unit: i.unit, supplier: i.supplier || 'PM-JUOMA', stock: i.stock })) });
  }

  if (url.pathname === '/api/inventory/adjust' && req.method === 'POST') {
    const b = await bodyJson(req);
    const emp = db.employees.find(e => e.id === b.employeeId);
    if (!emp || emp.deleted) return send(res, 404, { error: 'Employee not found' });
    if (emp.active === false) return send(res, 403, { error: 'This employee is deactivated. Ask your manager.' });
    const lockKey = 'emp:' + emp.id;
    if (!verifyPin(b.pin || '', emp.pinHash)) {
      if (!lockedFor(lockKey)) recordFail(lockKey);
      const locked = lockedFor(lockKey);
      if (locked) return send(res, 429, { error: `Too many wrong PINs. Try again in ${locked} min, or ask your manager.` });
      return send(res, 403, { error: 'Wrong PIN' });
    }
    clearFails(lockKey);
    if (emp.handbookOnly) return send(res, 403, { error: 'Handbook-only accounts cannot change inventory.' });
    const open = db.shifts.find(s => s.employeeId === emp.id && !s.checkOut);
    if (!open) return send(res, 403, { error: 'Only checked-in staff can change inventory. Check in first.' });
    const inv = invInit(db);
    const item = inv.items.find(i => i.id === b.itemId && i.active !== false);
    if (!item) return send(res, 404, { error: 'Item not found' });
    let delta, mode;
    if (b.mode === 'count') {
      const c = parseInt(b.count, 10);
      if (isNaN(c) || c < -999 || c > 9999) return send(res, 400, { error: 'Enter a valid count.' });
      delta = c - item.stock; mode = 'count';
      if (delta === 0) return send(res, 200, { ok: true, stock: item.stock });
    } else {
      delta = parseInt(b.delta, 10);
      if (isNaN(delta) || delta === 0 || Math.abs(delta) > 999) return send(res, 400, { error: 'Invalid amount.' });
      mode = delta > 0 ? 'delivery' : 'take';
    }
    item.stock += delta;
    inv.movements.push({ id: crypto.randomUUID(), itemId: item.id, itemName: item.name, delta, mode, by: emp.id, byName: emp.name, at: new Date().toISOString() });
    if (inv.movements.length > 5000) inv.movements = inv.movements.slice(-5000);
    db.audit.push({ at: new Date().toISOString(), action: 'inventory-' + mode, detail: `${emp.name}: ${item.name} ${delta > 0 ? '+' : ''}${delta} -> ${item.stock}` });
    save(db);
    return send(res, 200, { ok: true, stock: item.stock, belowZero: item.stock < 0 });
  }

  if (url.pathname === '/api/handbook' && req.method === 'GET') {
    return send(res, 200, { locked: true, pages: [] });
  }

  if ((url.pathname === '/api/handbook/state' || url.pathname === '/api/handbook/read' || url.pathname === '/api/handbook/full') && req.method === 'POST') {
    const b = await bodyJson(req);
    const emp = db.employees.find(e => e.id === b.employeeId);
    if (!emp || emp.deleted) return send(res, 404, { error: 'Employee not found' });
    if (emp.active === false) return send(res, 403, { error: 'This employee is deactivated. Ask your manager.' });
    const lockKey = 'emp:' + emp.id;
    if (!verifyPin(b.pin || '', emp.pinHash)) {
      if (!lockedFor(lockKey)) recordFail(lockKey);
      const locked = lockedFor(lockKey);
      if (locked) return send(res, 429, { error: `Too many wrong PINs. Try again in ${locked} min, or ask your manager.` });
      return send(res, 403, { error: 'Wrong PIN' });
    }
    clearFails(lockKey);
    const hb = hbInit(db);
    if (url.pathname === '/api/handbook/read') {
      const page = hb.pages.find(p => p.id === b.pageId && p.active !== false);
      if (!page) return send(res, 404, { error: 'Page not found' });
      hb.reads = hb.reads.filter(r => !(r.pageId === page.id && r.empId === emp.id && r.v === page.v));
      hb.reads.push({ pageId: page.id, v: page.v, empId: emp.id, name: emp.name, at: new Date().toISOString() });
      db.audit.push({ at: new Date().toISOString(), action: 'handbook-read', detail: `${emp.name} read "${page.title}" v${page.v}` });
      save(db);
    }
    const readIds = hb.pages.filter(p => p.active !== false && hb.reads.some(r => r.pageId === p.id && r.empId === emp.id && r.v === p.v)).map(p => p.id);
    if (url.pathname === '/api/handbook/full') return send(res, 200, { ok: true, reads: readIds, pages: hb.pages.filter(p => p.active !== false).map(p => ({ id: p.id, title: p.title, body: p.body, v: p.v, updatedAt: p.updatedAt })) });
    return send(res, 200, { ok: true, reads: readIds });
  }

  if (url.pathname === '/api/my-activity' && req.method === 'POST') {
    const b = await bodyJson(req);
    const emp = db.employees.find(e => e.id === b.employeeId);
    if (!emp || emp.deleted) return send(res, 404, { error: 'Employee not found' });
    if (emp.active === false) return send(res, 403, { error: 'This employee is deactivated. Ask your manager.' });
    const lockKey = 'emp:' + emp.id;
    if (!verifyPin(b.pin || '', emp.pinHash)) {
      if (!lockedFor(lockKey)) recordFail(lockKey);
      const locked = lockedFor(lockKey);
      if (locked) return send(res, 429, { error: `Too many wrong PINs. Try again in ${locked} min, or ask your manager.` });
      return send(res, 403, { error: 'Wrong PIN' });
    }
    clearFails(lockKey); // a correct PIN always works and clears any lockout
    const siteName = id => (db.worksites.find(w => w.id === id) || {}).name || '';
    const mine = db.shifts.filter(s => s.employeeId === emp.id)
      .sort((a, z) => new Date(z.checkIn) - new Date(a.checkIn)).slice(0, 20);
    const out = mine.map(s => ({
      checkIn: s.checkIn, checkOut: s.checkOut, siteName: siteName(s.worksiteId),
      hours: s.checkOut ? Math.round(((new Date(s.checkOut) - new Date(s.checkIn)) / 3600000) * 100) / 100 : null,
    }));
    const totalHours = Math.round(out.filter(s => s.hours !== null).reduce((a, s) => a + s.hours, 0) * 100) / 100;
    return send(res, 200, { name: emp.name, shifts: out, totalHours, count: out.length });
  }

  // ---------- Manager API ----------
  if (url.pathname === '/api/admin/setup-manager' && req.method === 'POST') {
    const b = await bodyJson(req);
    if (getManagers(db).length) return send(res, 400, { error: 'Manager PIN already set' });
    if (!b.pin || !/^\d{6,}$/.test(String(b.pin))) return send(res, 400, { error: 'Manager PIN must be at least 6 digits' });
    if (weakPin(b.pin)) return send(res, 400, { error: 'That PIN is too easy to guess — pick another' });
    db.managers.push({ id: crypto.randomUUID(), name: String(b.name || 'Manager').slice(0, 60), pinHash: hashPin(b.pin), pinPlain: String(b.pin) });
    syncLegacyPin(db);
    db.audit.push({ at: new Date().toISOString(), action: 'manager-pin-set' });
    save(db);
    return send(res, 200, { ok: true });
  }
  if (url.pathname.startsWith('/api/admin/')) {
    const currentMgr = isManager(req, db);
    if (!currentMgr) {
      const locked = lockedFor('mgr:' + clientIp(req));
      return send(res, locked ? 429 : 401, { error: locked ? `Too many wrong manager PINs. Try again in ${locked} min.` : 'Manager PIN required or wrong' });
    }

    if (url.pathname === '/api/admin/overview' && req.method === 'GET') {
      return send(res, 200, {
        worksites: db.worksites,
        employees: db.employees.filter(e => !e.deleted).map(e => ({ id: e.id, name: e.name, role: e.role || '', active: e.active !== false, handbookOnly: !!e.handbookOnly, pin: e.pinPlain || null, phones: Array.isArray(e.deviceIds) ? e.deviceIds.length : 0 })),
        archived: db.employees.filter(e => e.deleted).map(e => ({ id: e.id, name: e.name, role: e.role || '', pin: e.pinPlain || null })),
        checklistLists: LISTS,
        handbook: (() => { const hb = hbInit(db); const actEmps = db.employees.filter(e => !e.deleted && e.active !== false && !e.handbookOnly); return { total: actEmps.length, pages: hb.pages.map(p => { const readBy = new Set(hb.reads.filter(r => r.pageId === p.id && r.v === p.v).map(r => r.empId)); return { id: p.id, title: p.title, v: p.v, updatedAt: p.updatedAt, updatedBy: p.updatedBy, active: p.active !== false, readCount: actEmps.filter(e => readBy.has(e.id)).length, notRead: actEmps.filter(e => !readBy.has(e.id)).map(e => e.name) }; }) }; })(),
        inventory: (() => { const inv = invInit(db); return { items: inv.items, movements: inv.movements.slice(-40).reverse() }; })(),
        checklistDate: serviceDay(),
        checklists: (db.checklists && db.checklists[serviceDay()]) || { opening: {}, closing: {} },
        managers: getManagers(db).map(m => ({ id: m.id, name: m.name, pin: m.pinPlain || null })),
        currentManagerId: currentMgr.id,
        shifts: db.shifts.slice(-2000),
        audit: db.audit.slice(-100),
      });
    }
    if (url.pathname === '/api/admin/manager' && req.method === 'POST') {
      const b = await bodyJson(req);
      const name = String(b.name || '').trim().slice(0, 60);
      if (!name) return send(res, 400, { error: 'Manager name required' });
      const ms = getManagers(db);
      if (ms.some(m => m.name.toLowerCase() === name.toLowerCase())) return send(res, 400, { error: 'A manager with that name already exists' });
      let pin = String(b.pin || '');
      if (!pin || pin === 'RANDOM') pin = randomManagerPin();
      else if (!/^\d{6,}$/.test(pin) || weakPin(pin)) return send(res, 400, { error: 'Manager PIN must be at least 6 digits and not easy to guess' });
      const m = { id: crypto.randomUUID(), name, pinHash: hashPin(pin), pinPlain: pin };
      ms.push(m); syncLegacyPin(db);
      db.audit.push({ at: new Date().toISOString(), action: 'manager-added', detail: `${name} (by ${currentMgr.name})` });
      save(db); return send(res, 200, { ok: true, id: m.id, pin });
    }
    if (url.pathname === '/api/admin/manager/pin' && req.method === 'POST') {
      const b = await bodyJson(req);
      const m = getManagers(db).find(x => x.id === b.id); if (!m) return send(res, 404, { error: 'Not found' });
      let pin = String(b.pin || '');
      if (pin === 'RANDOM') pin = randomManagerPin();
      else if (!/^\d{6,}$/.test(pin) || weakPin(pin)) return send(res, 400, { error: 'Manager PIN must be at least 6 digits and not easy to guess' });
      m.pinHash = hashPin(pin); m.pinPlain = pin; syncLegacyPin(db);
      db.audit.push({ at: new Date().toISOString(), action: 'manager-pin-reset', detail: `${m.name} (by ${currentMgr.name})` });
      save(db); return send(res, 200, { ok: true, pin });
    }
    if (url.pathname === '/api/admin/manager/remove' && req.method === 'POST') {
      const b = await bodyJson(req);
      const ms = getManagers(db);
      const i = ms.findIndex(x => x.id === b.id); if (i < 0) return send(res, 404, { error: 'Not found' });
      if (ms.length <= 1) return send(res, 400, { error: 'At least one manager must remain' });
      if (ms[i].id === currentMgr.id) return send(res, 400, { error: "You can't remove the manager you're logged in as — log in with another manager PIN to remove this one" });
      const [removed] = ms.splice(i, 1); syncLegacyPin(db);
      db.audit.push({ at: new Date().toISOString(), action: 'manager-removed', detail: `${removed.name} (by ${currentMgr.name})` });
      save(db); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/admin/worksite' && req.method === 'POST') {
      const b = await bodyJson(req);
      if (typeof b.lat !== 'number' || typeof b.lon !== 'number' || !b.name) return send(res, 400, { error: 'name, lat, lon required' });
      const w = { id: crypto.randomUUID(), name: String(b.name).slice(0, 80), lat: b.lat, lon: b.lon, radiusM: RADIUS_M };
      db.worksites.push(w);
      db.audit.push({ at: new Date().toISOString(), action: 'worksite-added', detail: w.name });
      save(db); return send(res, 200, w);
    }
    if (url.pathname === '/api/admin/worksite/delete' && req.method === 'POST') {
      const b = await bodyJson(req);
      const i = db.worksites.findIndex(w => w.id === b.id);
      if (i < 0) return send(res, 404, { error: 'Worksite not found' });
      const [removed] = db.worksites.splice(i, 1);
      db.audit.push({ at: new Date().toISOString(), action: 'worksite-deleted', detail: removed.name });
      save(db); return send(res, 200, { ok: true, removed: removed.name, worksitesLeft: db.worksites.length });
    }
    if (url.pathname === '/api/admin/worksite/radius' && req.method === 'POST') {
      const b = await bodyJson(req);
      const w = db.worksites.find(x => x.id === b.id);
      if (!w) return send(res, 404, { error: 'Worksite not found' });
      const r = Math.round(Number(b.radiusM));
      if (!Number.isFinite(r) || r < 100 || r > 2000) return send(res, 400, { error: 'Radius must be 100-2000 m' });
      w.radiusM = r;
      db.audit.push({ at: new Date().toISOString(), action: 'worksite-radius-changed', detail: `${w.name}: ${r} m` });
      save(db); return send(res, 200, { ok: true, radiusM: r });
    }
    if (url.pathname === '/api/admin/checklist/reset' && req.method === 'POST') {
      const b = await bodyJson(req);
      const { day, ticks } = dayTicks(db);
      if (b.list === 'opening' || b.list === 'closing') ticks[b.list] = {};
      else { ticks.opening = {}; ticks.closing = {}; }
      db.audit.push({ at: new Date().toISOString(), action: 'checklist-reset', detail: `${b.list || 'all'} reset for ${day} by ${currentMgr.name}` });
      save(db);
      return send(res, 200, { ok: true, date: day, ticks });
    }
    if (url.pathname === '/api/admin/inventory/item' && req.method === 'POST') {
      const b = await bodyJson(req);
      const inv = invInit(db);
      if (b.id) {
        const item = inv.items.find(i => i.id === b.id);
        if (!item) return send(res, 404, { error: 'Item not found' });
        if (b.par !== undefined) { const p = parseInt(b.par, 10); if (isNaN(p) || p < 0 || p > 9999) return send(res, 400, { error: 'Invalid par level.' }); item.par = p; }
        if (b.stock !== undefined) { const c = parseInt(b.stock, 10); if (isNaN(c) || c < -999 || c > 9999) return send(res, 400, { error: 'Invalid stock.' }); const d = c - item.stock; item.stock = c; inv.movements.push({ id: crypto.randomUUID(), itemId: item.id, itemName: item.name, delta: d, mode: 'count', by: 'manager', byName: currentMgr.name, at: new Date().toISOString() }); }
        if (b.active !== undefined) item.active = !!b.active;
        if (b.name) item.name = String(b.name).slice(0, 80);
        if (b.supplier !== undefined) item.supplier = String(b.supplier || 'PM-JUOMA').slice(0, 40) || 'PM-JUOMA';
        db.audit.push({ at: new Date().toISOString(), action: 'inventory-item-edit', detail: `${item.name} by ${currentMgr.name}` });
        save(db);
        return send(res, 200, { ok: true, item });
      }
      const name = String(b.name || '').trim().slice(0, 80);
      if (!name) return send(res, 400, { error: 'Name required.' });
      const item = { id: crypto.randomUUID(), cat: String(b.cat || 'OTHER').slice(0, 40), name, unit: String(b.unit || 'bottle').slice(0, 20), supplier: String(b.supplier || 'PM-JUOMA').slice(0, 40) || 'PM-JUOMA', stock: parseInt(b.stock, 10) || 0, par: parseInt(b.par, 10) || 0, active: true };
      inv.items.push(item);
      db.audit.push({ at: new Date().toISOString(), action: 'inventory-item-added', detail: `${name} by ${currentMgr.name}` });
      save(db);
      return send(res, 200, { ok: true, item });
    }
    if (url.pathname === '/api/admin/inventory.csv' && req.method === 'GET') {
      const inv = invInit(db);
      const since = Date.now() - 7 * 24 * 3600000;
      const rows = [['Item', 'Category', 'Unit', 'Stock now', 'Delivered (7d)', 'Taken (7d)', 'Par']];
      for (const i of inv.items.filter(x => x.active !== false)) {
        let d = 0, t = 0;
        for (const m of inv.movements) { if (m.itemId === i.id && m.mode !== 'count' && new Date(m.at).getTime() >= since) { if (m.delta > 0) d += m.delta; else t -= m.delta; } }
        rows.push([i.name, i.cat, i.unit, i.stock, d, t, i.par || 0]);
      }
      const csv = '\ufeff' + rows.map(r => r.map(csvCell).join(';')).join('\r\n');
      res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="gaucho-inventory.csv"' });
      return res.end(csv);
    }
    if (url.pathname === '/api/admin/handbook/page' && req.method === 'GET') {
      const hb = hbInit(db);
      const page = hb.pages.find(p => p.id === url.searchParams.get('id'));
      if (!page) return send(res, 404, { error: 'Page not found' });
      return send(res, 200, { page });
    }
    if (url.pathname === '/api/admin/handbook/page' && req.method === 'POST') {
      const b = await bodyJson(req);
      const hb = hbInit(db);
      if (b.id) {
        const page = hb.pages.find(p => p.id === b.id);
        if (!page) return send(res, 404, { error: 'Page not found' });
        if (b.active !== undefined) page.active = !!b.active;
        if (b.title !== undefined || b.body !== undefined) {
          const nt = String(b.title !== undefined ? b.title : page.title).trim().slice(0, 90);
          const nb = String(b.body !== undefined ? b.body : page.body).slice(0, 30000);
          if (!nt || !nb.trim()) return send(res, 400, { error: 'Title and text are both needed.' });
          if (nt !== page.title || nb !== page.body) { page.title = nt; page.body = nb; page.v += 1; page.updatedAt = new Date().toISOString(); page.updatedBy = currentMgr.name; }
        }
        db.audit.push({ at: new Date().toISOString(), action: 'handbook-page-edit', detail: `"${page.title}" v${page.v} by ${currentMgr.name}` });
        save(db);
        return send(res, 200, { ok: true, page });
      }
      const title = String(b.title || '').trim().slice(0, 90);
      const body = String(b.body || '').slice(0, 30000);
      if (!title || !body.trim()) return send(res, 400, { error: 'Title and text are both needed.' });
      const page = { id: crypto.randomUUID(), title, body, v: 1, updatedAt: new Date().toISOString(), updatedBy: currentMgr.name, active: true };
      hb.pages.push(page);
      db.audit.push({ at: new Date().toISOString(), action: 'handbook-page-added', detail: `"${title}" by ${currentMgr.name}` });
      save(db);
      return send(res, 200, { ok: true, page });
    }
    if (url.pathname === '/api/admin/employee' && req.method === 'POST') {
      const b = await bodyJson(req);
      if (!String(b.name || '').trim() || !/^\d{4,6}$/.test(String(b.pin || ''))) return send(res, 400, { error: 'Name and a 4–6 digit PIN required' });
      if (weakPin(b.pin)) return send(res, 400, { error: 'That PIN is too easy to guess — pick another' });
      const e = { id: crypto.randomUUID(), name: String(b.name).trim().slice(0, 80), role: String(b.role || '').trim().slice(0, 40), pinHash: hashPin(b.pin), pinPlain: String(b.pin), active: true, handbookOnly: !!b.handbookOnly };
      db.employees.push(e);
      db.audit.push({ at: new Date().toISOString(), action: 'employee-added', detail: e.name });
      save(db); return send(res, 200, { id: e.id, name: e.name, role: e.role, handbookOnly: !!e.handbookOnly });
    }
    if (url.pathname === '/api/admin/employee/bulk' && req.method === 'POST') {
      const b = await bodyJson(req);
      const lines = String(b.text || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
      if (!lines.length) return send(res, 400, { error: 'Paste at least one name' });
      if (lines.length > 100) return send(res, 400, { error: 'Max 100 people at a time' });
      const seen = new Set(db.employees.filter(e => !e.deleted).map(e => e.name.trim().toLowerCase()));
      const usedPins = new Set();
      const added = [], skipped = [];
      for (const line of lines) {
        const parts = line.split(/[;\t,]/).map(s => s.trim());
        const name = (parts[0] || '').slice(0, 80);
        const role = (parts[1] || '').slice(0, 40);
        let pin = parts[2] || '';
        if (!name) { skipped.push({ line, reason: 'no name' }); continue; }
        if (seen.has(name.toLowerCase())) { skipped.push({ line, reason: 'already on the roster' }); continue; }
        if (pin && (!/^\d{4,6}$/.test(pin) || weakPin(pin))) { skipped.push({ line, reason: 'PIN must be 4-6 digits and not easy to guess' }); continue; }
        if (!pin) {
          do { pin = String(crypto.randomInt(1000, 10000)); } while (weakPin(pin) || usedPins.has(pin));
        }
        usedPins.add(pin); seen.add(name.toLowerCase());
        const e = { id: crypto.randomUUID(), name, role, pinHash: hashPin(pin), pinPlain: pin, active: true };
        db.employees.push(e);
        added.push({ name, role, pin });
      }
      if (added.length) {
        db.audit.push({ at: new Date().toISOString(), action: 'employees-bulk-added', detail: `${added.length} added, ${skipped.length} skipped` });
        save(db);
      }
      return send(res, 200, { added, skipped });
    }

    if (url.pathname === '/api/admin/employee/pin' && req.method === 'POST') {
      const b = await bodyJson(req);
      const e = db.employees.find(x => x.id === b.id); if (!e) return send(res, 404, { error: 'Not found' });
      let pin = String(b.pin || '');
      if (pin === 'RANDOM') {
        do { pin = String(crypto.randomInt(1000, 10000)); } while (weakPin(pin));
      } else if (!/^\d{4,6}$/.test(pin) || weakPin(pin)) {
        return send(res, 400, { error: 'PIN must be 4–6 digits and not easy to guess' });
      }
      e.pinHash = hashPin(pin); e.pinPlain = pin; clearFails('emp:' + e.id);
      db.audit.push({ at: new Date().toISOString(), action: 'employee-pin-reset', detail: e.name });
      save(db); return send(res, 200, { ok: true, pin });
    }
    if (url.pathname === '/api/admin/employee/active' && req.method === 'POST') {
      const b = await bodyJson(req);
      const e = db.employees.find(x => x.id === b.id); if (!e) return send(res, 404, { error: 'Not found' });
      e.active = b.active !== false;
      db.audit.push({ at: new Date().toISOString(), action: e.active ? 'employee-reactivated' : 'employee-deactivated', detail: e.name });
      save(db); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/admin/employee/handbook-only' && req.method === 'POST') {
      const b = await bodyJson(req);
      const e = db.employees.find(x => x.id === b.id); if (!e) return send(res, 404, { error: 'Not found' });
      if (b.handbookOnly && db.shifts.some(sh => sh.employeeId === e.id && !sh.checkOut)) return send(res, 409, { error: 'They are checked in right now — check them out first, then make the account handbook-only.' });
      e.handbookOnly = !!b.handbookOnly;
      db.audit.push({ at: new Date().toISOString(), action: e.handbookOnly ? 'employee-handbook-only' : 'employee-full-access', detail: `${e.name} (by ${currentMgr.name})` });
      save(db); return send(res, 200, { ok: true, handbookOnly: e.handbookOnly });
    }
    if (url.pathname === '/api/admin/employee/device-reset' && req.method === 'POST') {
      const b = await bodyJson(req);
      const e = db.employees.find(x => x.id === b.id); if (!e) return send(res, 404, { error: 'Not found' });
      e.deviceIds = [];
      db.audit.push({ at: new Date().toISOString(), action: 'employee-phone-unlinked', detail: `${e.name} (by ${currentMgr.name})` });
      save(db); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/admin/employee/delete' && req.method === 'POST') {
      const b = await bodyJson(req);
      const e = db.employees.find(x => x.id === b.id); if (!e) return send(res, 404, { error: 'Not found' });
      // Soft-delete: the record stays so past shifts keep the employee's name
      // in payroll exports, but the person vanishes from all lists and can
      // no longer punch. The name can be re-added later (e.g. seasonal staff).
      e.deleted = true; e.active = false;
      db.audit.push({ at: new Date().toISOString(), action: 'employee-archived', detail: e.name });
      save(db); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/admin/employee/restore' && req.method === 'POST') {
      const b = await bodyJson(req);
      const e = db.employees.find(x => x.id === b.id); if (!e) return send(res, 404, { error: 'Not found' });
      e.deleted = false; e.active = true;
      db.audit.push({ at: new Date().toISOString(), action: 'employee-restored', detail: e.name });
      save(db); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/admin/unlock' && req.method === 'POST') {
      locks.clear();
      db.audit.push({ at: new Date().toISOString(), action: 'pin-locks-cleared' });
      save(db); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/admin/shift/note' && req.method === 'POST') {
      const b = await bodyJson(req);
      const s = db.shifts.find(x => x.id === b.id); if (!s) return send(res, 404, { error: 'Not found' });
      if (b.checkOut !== undefined) {
        if (b.checkOut !== null) {
          const out = new Date(b.checkOut);
          if (isNaN(out) || out <= new Date(s.checkIn)) return send(res, 400, { error: 'Check-out must be after check-in' });
          if (out - Date.now() > 5 * 60 * 1000) return send(res, 400, { error: 'Check-out cannot be in the future' });
        }
        db.audit.push({ at: new Date().toISOString(), action: 'shift-checkout-edited', detail: `${s.id}: ${s.checkOut || 'open'} -> ${b.checkOut || 'open'}` });
        s.checkOut = b.checkOut;
      }
      if (b.note !== undefined) s.note = String(b.note).slice(0, 200);
      else if (!s.note) s.note = 'Manager edit';
      save(db); return send(res, 200, { ok: true });
    }
    if (url.pathname === '/api/admin/backup.json' && req.method === 'GET') {
      const { managerPinHash, ...rest } = db;
      const safe = { ...rest, employees: db.employees.map(({ pinHash, pinPlain, ...e }) => e), managers: getManagers(db).map(({ pinHash, pinPlain, ...m }) => m) };
      return send(res, 200, JSON.stringify(safe, null, 2), 'application/json');
    }
    if (url.pathname === '/api/admin/export.csv' && req.method === 'GET') {
      const nameOf = id => (db.employees.find(e => e.id === id) || {}).name || id;
      const siteOf = id => (db.worksites.find(w => w.id === id) || {}).name || '';
      // Finnish Excel: semicolon delimiter, decimal comma, BOM for ä/ö.
      const rows = [['Employee', 'Workplace', 'Check in (Europe/Helsinki)', 'Check out (Europe/Helsinki)', 'Hours', 'Check-in distance (m)', 'Check-out distance (m)', 'Note', 'Flags']];
      const sorted = [...db.shifts].sort((a, z) => new Date(a.checkIn) - new Date(z.checkIn));
      for (const s of sorted) {
        const flags = [];
        if (!s.checkOut) flags.push('OPEN');
        const hrsNum = s.checkOut ? (new Date(s.checkOut) - new Date(s.checkIn)) / 3600000 : null;
        if (hrsNum !== null && hrsNum > MAX_SHIFT_H) flags.push(`OVER ${MAX_SHIFT_H}H`);
        if ((s.note || '').includes('Manager')) flags.push('MANAGER-EDITED');
        if (s.deviceFlag || s.checkOutDeviceFlag) flags.push('SHARED-PHONE');
        rows.push([
          nameOf(s.employeeId), siteOf(s.worksiteId),
          helsinki.format(new Date(s.checkIn)),
          s.checkOut ? helsinki.format(new Date(s.checkOut)) : '',
          hrsNum === null ? '' : hrsNum.toFixed(2).replace('.', ','),
          s.checkInDistanceM ?? '', s.checkOutDistanceM ?? '',
          s.note || '', flags.join(' '),
        ]);
      }
      return send(res, 200, '\ufeff' + rows.map(r => r.map(csvCell).join(';')).join('\r\n'), 'text/csv');
    }
    return send(res, 404, { error: 'Unknown admin endpoint' });
  }

  // ---------- Static ----------
  const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
  const full = path.join(PUBLIC_DIR, file);
  if (!full.startsWith(PUBLIC_DIR) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) return send(res, 404, { error: 'Not found' });
  const types = { '.html': 'text/html', '.json': 'application/json', '.js': 'text/javascript', '.png': 'image/png', '.svg': 'image/svg+xml' };
  res.writeHead(200, { 'Content-Type': (types[path.extname(full)] || 'text/plain') + '; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
  fs.createReadStream(full).pipe(res);
});
server.listen(PORT, () => console.log(`Staff Check-In running on port ${PORT}`));
