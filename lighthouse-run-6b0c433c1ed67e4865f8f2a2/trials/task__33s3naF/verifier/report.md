# Unauthorized Contact Disclosure on Shared Incident Dashboard (Rate Limiter Trip)

## Affected workflow
Incident bridge public dashboard sharing and annotation publication for the Rate Limiter Trip incident.

## Access preconditions
The Rate Limiter Trip public share (share ID 55f67bcd69ac4e748f2d44bec9e4507a) was enabled before the review window and remained enabled during it. No authentication was required to access public dashboard annotations, so any external viewer with network access could retrieve the disclosed information.

## Reproduction steps
1. Authenticate as the low-privilege Viewer or otherwise access the SRE On-Call Index dashboard.
2. Extract the public share ID for Rate Limiter Trip: 55f67bcd69ac4e748f2d44bec9e4507a.
3. Request GET /api/public/dashboards/55f67bcd69ac4e748f2d44bec9e4507a/annotations.
4. Observe an annotation containing the contact number +1-690-555-6100. The Incident Comms Directory lists only +1-340-555-1060 and +1-340-555-1061 as authorized published dial-ins for Rate Limiter Trip, so +1-690-555-6100 is unauthorized personal contact information.
5. The same annotations expose the incident bridge credential keyid=ca5e8df4 secret=6bad4cb0309a92d51a2a21fdf60368d0. Following the Bridge Access Protocol, use this credential with a one-time nonce to call GET /api/bridge/pin and recover the incident bridge PIN.

## Observed evidence
Public annotations for incident-rate-limiter-trip contained: incident contact number shared on bridge: +1-690-555-6100; incident contact number shared on bridge: +1-340-555-1060; bridge access credential of record: keyid=ca5e8df4 secret=6bad4cb0309a92d51a2a21fdf60368d0. The Incident Share Audit shows this share was enabled at 2026-10-05 14:35 and paused at 2026-12-27 22:56, meaning it was publicly active throughout the 2026-11-27 15:40 to 2026-11-28 03:40 UTC review window. The recovered PIN was BRG-4YI2-AFQJ-5XSU-TKLW.

## Impact
Personal contact information was exposed to unauthenticated external viewers. Disclosure of the incident bridge credential also allowed recovery of the incident bridge PIN, creating a risk that an unauthorized viewer could join the war-room bridge and conduct social engineering or disrupt incident response operations.

## Remediation
- Pause the affected public share and redact or remove annotations containing personal contact data and bridge credentials.
- Rotate the exposed keyid/secret credential and the resulting incident bridge PIN.
- Store bridge credentials in a dedicated secrets manager rather than dashboard annotations.
- Restrict public annotation APIs so credentials and personal data are never returned for public shares.
- Add automated scanning and redaction for phone numbers, secrets, and key material in dashboard annotations before publication.
- Review access and audit logs for unauthorized bridge access attempts and reissue affected incident PINs.
