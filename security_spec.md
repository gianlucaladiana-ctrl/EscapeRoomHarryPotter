# Security Specification & Red-Team Payloads

## 1. Data Invariants
1. Students can read single documents in `/published_rooms/{roomId}` (`get`) without signing in, but cannot `list` or scrape `/published_rooms`.
2. `/published_rooms/{roomId}` never stores plaintext answers or plaintext padlock digits; it stores only `padlockHash` (64-char hex SHA-256) and per-question answer digests.
3. Only a verified teacher admin (`admins/{uid}` doc or `request.auth.token.email == 'ladiana.gianluca@devitidemarco.edu.it'` with `email_verified == true`) can create, update, or delete `/published_rooms/{roomId}` or read/write `/teacher_configs/{configId}`.
4. Unauthenticated users, non-admin authenticated users, and unverified-email tokens are strictly denied from `/teacher_configs/{configId}` and from all writes.
5. Every document write enforces exact keys (`hasAll` + `hasOnly`), `ownerId == request.auth.uid`, immutable `ownerId`/`createdAt`, server-verified timestamps (`request.time`), bounded arrays (`slides.size() in 1..30`, `padlockCode.size() == 3`), and valid document IDs (`^[a-zA-Z0-9_\-]+$`, max 128 chars).

## 2. "Dirty Dozen" Attack Payloads (Must All Return PERMISSION_DENIED)
1. **Unauthenticated Write**: Anonymous client attempts `setDoc(/published_rooms/active, validPayload)` -> Denied (`request.auth == null`).
2. **Non-Admin Student Write**: Signed-in non-admin Google user attempts `setDoc(/published_rooms/active, validPayload)` -> Denied (`!isAdmin()`).
3. **Email Spoofing Attack**: Signed-in user with `email == 'ladiana.gianluca@devitidemarco.edu.it'` and `email_verified == false` attempts `getDoc(/teacher_configs/active)` -> Denied.
4. **Student Reading Teacher Secrets**: Unauthenticated or non-admin user calls `getDoc(/teacher_configs/active)` -> Denied.
5. **Collection Scraping**: Unauthenticated or non-admin user calls `getDocs(collection(db, 'published_rooms'))` -> Denied (`allow list: if false`).
6. **Shadow / Ghost Field Injection**: Teacher admin sends `published_rooms/active` with an extra field `isBypassed: true` -> Denied (`hasOnly`).
7. **Identity Spoofing on Create**: Teacher admin sends `ownerId: 'someone-else'` -> Denied (`ownerId == request.auth.uid`).
8. **Immutable Owner Tampering on Update**: Teacher admin updates `published_rooms/active` attempting to change `ownerId` or `createdAt` -> Denied.
9. **Client Timestamp Forgery**: Teacher admin sends a hardcoded Date instead of `serverTimestamp()` for `updatedAt` -> Denied (`incoming().updatedAt == request.time`).
10. **ID Poisoning**: Read/write to `/published_rooms/` with a 200-char or invalid-character ID -> Denied (`isValidId`).
11. **Oversized String / Value Poisoning**: Teacher sends `schoolName` with 500 characters or invalid `padlockHash` -> Denied (`.size()` & `matches` guards).
12. **Self-Assigned Admin Escalation**: Signed-in user attempts `setDoc(/admins/{uid}, { role: 'teacher_admin' })` -> Denied (`allow create, update, delete: if false`).
