# ScamShield Security, Privacy & Anti-Abuse Controls

1. **Authentication & RBAC**: Passwords hashed with `bcrypt`; stateless JWT bearer tokens enforce `user`, `moderator`, and `admin` permissions.
2. **Privacy & Reporter Pseudonymization**: Public report feeds display deterministic HMAC-like pseudonym tags (`anon-<hash>`) instead of emails or IP addresses. No OTPs, passwords, or banking credentials are stored.
3. **Defamation Safeguards**: Unverified reports are strictly labeled `reported` or `under_review`. Only moderators/admins can mark indicators `verified`, and any entry can be challenged through `/api/v1/reports/{id}/dispute`.
4. **Abuse & Spam Prevention**: Sliding-window per-IP rate limiting protects analysis, reporting, extension, and webhook endpoints; 24-hour duplicate report detection prevents brigading.
5. **Security Headers & Auditability**: Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Permissions-Policy`. All auth, report, vote, moderation, and dispute transitions write immutable `AuditLog` entries.
6. **Telegram Webhook Verification**: `/api/v1/telegram/webhook` enforces `X-Telegram-Bot-Api-Secret-Token` validation.

