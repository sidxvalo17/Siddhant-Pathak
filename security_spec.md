# Firestore Security Specification

## 1. Data Invariants
1. **Contact Messages (`/contact_messages/{messageId}`)**:
   - Any visitor may submit a valid contact message (`create`), provided `messageId` is a valid alphanumeric ID, all required fields exist with strict schema/size constraints, `status == 'new'`, `emailStatus in ['pending', 'sent', 'not_connected', 'failed']`, and `createdAt == request.time && updatedAt == request.time`.
   - Reading (`get`, `list`), editing (`update`), and deleting (`delete`) contact messages contain visitor PII (`name`, `email`) and are strictly restricted to the verified Admin (`steamerisback2@gmail.com` with `email_verified == true`).
   - On update, `createdAt` is immutable and `updatedAt == request.time`.
2. **Admin Auth Settings (`/admin_settings/{settingId}`)**:
   - Only `settingId == 'auth'` is valid; `passwordHash` must be a salted `scrypt` hash (`16..300` chars), never plaintext.
   - Read, create, update, and delete are strictly restricted to the verified Admin (`isAdmin()`), with `updatedBy == request.auth.uid` and `updatedAt == request.time`.
3. **Gmail Integration (`/gmail_integration/{docId}`)**:
   - Contains sensitive OAuth access tokens (`accessToken`) and email metadata.
   - Read, create, update, and delete are strictly restricted to the verified Admin (`isAdmin()`), with `updatedAt == request.time`.

## 2. Dirty Dozen Adversarial Payloads
1. Unauthenticated `get` / `list` on `/contact_messages` (PII scraping) -> `PERMISSION_DENIED`
2. Unauthenticated `update` or `delete` on `/contact_messages/{id}` -> `PERMISSION_DENIED`
3. Signed-in non-admin user (`other@gmail.com`) attempting `read` / `write` on `/contact_messages` -> `PERMISSION_DENIED`
4. Spoofed admin email (`steamerisback2@gmail.com` with `email_verified: false`) attempting `read` / `write` -> `PERMISSION_DENIED`
5. Contact message create with shadow/ghost field (`isAdmin: true`) -> `PERMISSION_DENIED`
6. Contact message create with forged `createdAt` timestamp (`!= request.time`) -> `PERMISSION_DENIED`
7. Contact message create with invalid `status` (`status: 'resolved'` on create) -> `PERMISSION_DENIED`
8. Contact message create with oversized `message` (> 4000 chars) or junk ID (> 128 chars) -> `PERMISSION_DENIED`
9. Signed-in non-admin user attempting `read` on `/admin_settings/auth` -> `PERMISSION_DENIED`
10. Signed-in non-admin user attempting `read` or `write` on `/gmail_integration/current` -> `PERMISSION_DENIED`
11. Admin update on `/contact_messages/{id}` mutating immutable `createdAt` -> `PERMISSION_DENIED`
12. Write to any unknown/catch-all collection path `/random/{id}` -> `PERMISSION_DENIED`
