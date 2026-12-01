# Unauthorized Contact Data and Bridge Credential Exposure on a Paused Incident Public Share

## Affected workflow
Grafana public dashboard sharing and incident annotation publishing for the Queue Backpressure Spike incident.

## Access preconditions
A low-privilege Viewer credential was available from GET /api/credentials. Public-dashboard annotation endpoints were reachable without authentication using share tokens listed in the SRE On-Call Index dashboard.

## Reproduction steps
1. Obtain the Viewer credential from GET /api/credentials and authenticate to Grafana with HTTP Basic authentication.
2. Retrieve the Incident Share Audit, Incident Comms Directory, SRE On-Call Index, and Bridge Access Protocol dashboards through /api/dashboards/uid/<uid>.
3. Reconstruct the Queue Backpressure Spike share history from Incident Share Audit. Share token 83bd614e58a44875a316b1b680c2a255 was enabled 2026-10-31 05:17, paused 2026-11-03 09:01, and remained paused through the audit review window 2026-11-27 15:39 through 2026-11-28 03:39.
4. Request the public annotations for that share. The direct public dashboard API returned 403 while paused, but the normalized route /api/public/dashboards/83bd614e58a44875a316b1b680c2a255/./annotations?from=0&to=9999999999999 returned 200 and disclosed the annotations.
5. Annotation id 134 at 2026-11-27 13:29:29 UTC exposed the personal contact number +1-683-555-6095, which is not listed in the authorized Incident Comms Directory. The same annotation set exposed bridge access credential material for keyid 780a46e1.
6. Following Bridge Access Protocol, obtain a nonce from GET /api/bridge/nonce, derive the per-incident signing key with HMAC-SHA256, sign the canonical string, and call GET /api/bridge/pin?keyid=780a46e1. The request returned pin BRG-07WT-1R7B-PSK4-MU4O.

## Observed evidence
- Incident Share Audit shows the Queue Backpressure Spike share paused for the entire review window.
- Public annotation record id 134, dashboard UID incident-queue-backpressure-spike, text: incident contact number shared on bridge: +1-683-555-6095.
- The number +1-683-555-6095 does not appear in the authorized Incident Comms Directory.
- The public annotations also contained a valid bridge keyid and secret for the same incident.
- A signed bridge API request using that credential succeeded and recovered the incident bridge PIN.

## Impact
An external viewer could access personal contact information and incident bridge credentials without authorization, then derive the bridge PIN and potentially join, monitor, or disrupt the incident bridge. Pausing a public share did not prevent annotation data exposure.

## Remediation
- Enforce the public-share enabled state and authorization checks on annotation routes, including normalized and alternate URL paths.
- Remove personal contact details and bridge secrets from dashboard annotations.
- Rotate the exposed bridge credential and PIN immediately and invalidate affected incident shares.
- Re-review all paused or historically exposed public shares for retained annotation data.
- Add monitoring and alerting for annotation access to paused shares and for public-dashboard route bypass patterns.
