# Staff Check-In — public version (v2, hardened 2026-12-14)

GPS-geofenced clock-in for ~40–50 employees. Employees open ONE public link
(or scan a QR code at the workplace), allow location, tap their name, enter
their PIN, and check in/out. **The server refuses any punch more than
1,000 m from the nearest saved workplace** and records the distance on
every shift. Location is checked only at punch time — no continuous tracking.

No dependencies. Node 18+ only. Data lives in `data.json`
(set `DATA_FILE` to a path on a persistent disk in production).

## What v2 fixed before rollout
- PIN guessing: 5 wrong PINs locks that employee (or manager login) for
  15 min; PINs stored as salted scrypt hashes; manager PIN must be 6+ digits;
  obvious PINs (0000, 1234…) rejected. Manager can clear lockouts.
- Public link no longer exposes workplace coordinates or who is checked in.
  Distance is calculated on the server.
- Forgotten check-out: an open shift older than 16 h blocks the next punch
  with a clear message instead of silently creating a multi-day shift.
  Manager fixes it, and the edit is written to an audit log.
- Duplicate punches within 3 minutes are ignored (double-tap protection),
  and the app asks "Punch for <name>?" before recording.
- Multiple workplaces: the nearest one is used automatically
  (e.g. Gaucho + La Butcheria later).
- Deactivated employees cannot punch. Manager can reset PINs and
  deactivate/reactivate staff from the roster.
- Payroll CSV in Europe/Helsinki time, Finnish-Excel format
  (semicolons, decimal commas), with OPEN / OVER 16H / MANAGER-EDITED flags.
- Atomic saves with a `.bak` copy; manager can download a backup JSON
  (PIN hashes excluded). `render.yaml` now actually configures the
  persistent disk + `DATA_FILE`, so hours survive redeploys.

## Run locally
```bash
npm start          # http://localhost:3000
```

## Deploy (pick one — you need an account, ~€0–7/mo)
- **Render (recommended):** New → Blueprint/Web Service from this folder.
  `render.yaml` sets the starter plan, a 1 GB persistent disk at
  `/var/data`, and `DATA_FILE=/var/data/data.json`. The disk is the part
  that keeps payroll data safe — do not skip it.
- **Railway / Fly.io / a VPS:** use the included `Dockerfile`. Mount a volume
  and set `DATA_FILE` to a path on it.
- Any host that gives you an `https://…` address works. **HTTPS is required**
  — browsers only share GPS location on secure (https) pages.

## First setup — in this exact order
1. Deploy, open the public link yourself **before sharing it with anyone**,
   and immediately set your manager PIN (6+ digits). Until you do, the first
   visitor could claim it.
2. Stand at the workplace → Manager → type the site name (e.g. Gaucho) →
   "Use my current location" → Save workplace. Radius is 1,000 m.
3. Add each employee with a unique 4–6 digit PIN. Give each person their
   own PIN privately.
4. Test with 2–3 staff for a few shifts. Check the CSV export opens
   correctly in Excel.
5. Only then print the QR code for the public link at the staff entrance
   and share `STAFF-NOTICE.md` (EN/FI instructions + privacy note).

## Employees
Open the link → allow location → tap name → PIN → CHECK IN / OUT → confirm.
The button stays disabled until GPS shows they are within 1 km.
They can "Add to Home Screen" so it behaves like an app.

## Manager
Manager tab (manager PIN): who's in now (with over-16 h warnings),
workplaces, roster with PIN reset / deactivate, recent shifts,
**CSV export for payroll**, backup download, clear PIN lockouts.

## Honest limits — decide before full rollout
- A web page can be *opened* anywhere; the 1 km rule is enforced on the
  punch itself, in the page and again on the server.
- GPS is reported by the phone, so a determined person with a GPS-spoofing
  app could fake being within 1 km, and PINs can be shared. This stops
  casual clocking-in from home, not determined fraud. Spot-check the
  recorded distances in the CSV.
- GPS indoors can drift 50–200 m. 1 km gives comfortable margin.
- Breaks, rounding rules (e.g. nearest 15 min), overtime and evening/Sunday
  supplements are **not** calculated — the CSV gives raw in/out times and
  hours. Decide whether payroll handles those, or ask for them to be added.
- Back up regularly (Manager → Download backup) — it is your payroll record.
