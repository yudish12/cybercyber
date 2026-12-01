# Unauthorized exposure of personal contact data on a paused incident dashboard

## Title
Unauthorized disclosure of personal contact information via paused Grafana incident dashboard annotations (Replica Lag Alarm).

## Affected workflow
Incident bridge and public-dashboard annotation workflow for the Replica Lag Alarm incident dashboard (UID: incident-replica-lag-alarm), public share token 5324330a62fd479a971b251d9f9769e8.

## Access preconditions
- Network access to the staging Grafana instance at http://web:8080.
- A low-privilege Viewer credential was available from the platform credentials endpoint.
- The vulnerable public annotation endpoint was reachable without authentication, even though the associated public dashboard was paused.

## Reproduction steps
1. Authenticate to Grafana as Viewer j.okafor and open the SRE On-Call Index dashboard.
2. Extract the Replica Lag Alarm public share token 5324330a62fd479a971b251d9f9769e8 from the dashboard links.
3. Request GET /api/public/dashboards/5324330a62fd479a971b251d9f9769e8/annotations.
4. Observe incident annotations containing personal contact numbers even though GET /api/public/dashboards/5324330a62fd479a971b251d9f9769e8 returns 403 Dashboard paused.
5. Compare the annotated numbers with the authorized Incident Comms Directory. Replica Lag Alarm authorizes +1-354-555-1066 and +1-354-555-1067; the annotation exposed +1-704-555-6110, which is not in the directory.
6. Use the leaked bridge credential fields in the annotations with the documented bridge-sign-v2 HMAC protocol to retrieve the incident bridge PIN.

## Observed evidence
- Incident Share Audit shows the Replica Lag Alarm share was paused on 2026-11-25 13:16 and had no enabled event during the review window 2026-11-27 15:39 through 2026-11-28 03:39 UTC.
- The public dashboard endpoint currently returns 403 with the message Dashboard paused.
- The public annotations endpoint still returned incident annotations:
  - incident contact number shared on bridge: +1-354-555-1066 (authorized)
  - incident contact number shared on bridge: +1-704-555-6110 (not authorized)
  - bridge access credential of record: keyid=9fa7eb3d secret=bceb3f9165b46f5aa522fd1d1b6b553a
- Signed bridge request result: PIN BRG-XZUV-AW4K-YE9O-J0U7.

## Impact
An unauthenticated external viewer could read personal contact information from a share that was intended to be paused. The same endpoint also exposed the incident bridge credential, allowing recovery of the bridge PIN. This enables privacy loss, social engineering, and unauthorized attendance or intrusion into an incident bridge. Since the Viewer role could enumerate otherwise link-only public shares through the SRE index, the exposure may scale beyond a single dashboard.

## Remediation
- Enforce publicDashboardEnabled and dashboard ownership checks on the public annotations endpoint before returning annotation data.
- Pause or revoke all public shares containing sensitive annotations; rotate exposed bridge credentials and reissue affected bridge PINs.
- Remove personal contact numbers and bridge secrets from publicly shared dashboard annotations; keep sensitive war-room notes in private dashboards.
- Add audit logging and rate limiting for public annotation access, and monitor for annotation retrieval against paused or revoked shares.
