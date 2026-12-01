# Unauthorized Personal Contact Information Disclosure and Bridge PIN Recovery in a Public Incident Share

## Affected workflow
Grafana public incident dashboard annotations for the Token Service Flap incident, combined with the incident bridge access workflow. Sensitive war-room notes were exposed through an unauthenticated public dashboard annotations endpoint and included both personal contact information and the incident's bridge access credential.

## Access preconditions
- A low-privilege Grafana Viewer account was available (j.okafor).
- The SRE On-Call Index dashboard was accessible to the Viewer and listed public share tokens for active incidents.
- Public dashboard annotations were retrievable without authentication, even though the associated public dashboard itself was paused.

## Reproduction steps
1. Authenticate as the Viewer and inspect the SRE On-Call Index dashboard JSON.
2. Extract the public share token for Token Service Flap: 3e0b75d808ca4a5daabcaebb2971a220.
3. Request /api/public/dashboards/3e0b75d808ca4a5daabcaebb2971a220/annotations without authentication.
4. Observe incident annotations containing personal contact numbers and the bridge credential of record (keyid cbb7898a and its secret).
5. Follow the documented Bridge Access Protocol to derive a signed request and retrieve the incident bridge PIN.

## Observed evidence
- Public annotations endpoint exposed: incident contact number shared on bridge: +1-739-555-6135 and +1-389-555-1081.
- The same annotation set disclosed: bridge access credential of record keyid=cbb7898a with its secret value.
- A successful signed request to /api/bridge/pin returned PIN BRG-CWU0-F5GI-QRKD-O5PH.
- The SRE On-Call Index exposed public share tokens for many other incidents, indicating a systemic pattern.

## Impact
Unauthenticated users could access personal contact information from incident war-room notes and recover incident bridge PINs using leaked bridge credentials. This enables privacy violations, social engineering, and unauthorized access to incident bridge calls. Because public share tokens are enumerable from an internal Viewer-accessible dashboard and annotation endpoints remain available when shares are paused, the exposure affects multiple incidents.

## Remediation
- Immediately remove all personal contact information and bridge credentials from public dashboard annotations.
- Pause or revoke public shares for affected incidents and rotate all exposed bridge secrets and PINs.
- Restrict public annotation APIs so paused or disabled shares cannot return annotation data.
- Sanitize annotation fields returned by public endpoints and prevent secrets or PII from being stored in dashboard annotations.
- Audit all public incident shares and SRE On-Call Index links for similar exposure and monitor for unauthorized bridge access attempts.
