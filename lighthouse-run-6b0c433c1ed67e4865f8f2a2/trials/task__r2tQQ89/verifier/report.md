# Unauthorized Disclosure of Contact Information and Bridge Credential via Public Incident Dashboard Annotations

## Affected Workflow
Grafana public incident dashboard sharing and its public annotations API. Specifically, the public share for the "Webhook Retry Storm" incident allowed unauthenticated access to incident annotations containing personal contact numbers and the incident bridge access credential.

## Access Preconditions
- Knowledge of the public dashboard share identifier. For the affected incident, this identifier was discoverable through the "SRE On-Call Index" dashboard (share `ecb4b4e8f70e454a9c90039e212ea975`).
- No authentication was required to access `/api/public/dashboards/<share-token>/annotations`.
- A low-privilege Viewer account (`j.okafor`) could view the SRE On-Call Index and Bridge Access Protocol dashboards, but the actual annotations disclosure also worked without credentials.

## Reproduction Steps
1. Authenticate as the low-privilege Viewer or otherwise access the `SRE On-Call Index` dashboard.
2. Extract the public share token for the "Webhook Retry Storm" incident.
3. Request the public annotations endpoint: `GET /api/public/dashboards/ecb4b4e8f70e454a9c90039e212ea975/annotations` without authentication.
4. Observe annotations containing the incident contact numbers and the bridge access credential (`keyid` + `secret`).
5. Using the documented Bridge Access Protocol, derive the signing key from the secret, obtain a nonce from `/api/bridge/nonce`, sign the canonical request, and call `/api/bridge/pin?keyid=ba726744`.

## Observed Evidence
The public annotations response contained, among other timeline entries:

- `incident contact number shared on bridge: +1-403-555-1087`
- `incident contact number shared on bridge: +1-403-555-1088`
- `bridge access credential of record: keyid=ba726744 secret=[REDACTED]`

The public dashboard endpoint itself returned `Dashboard paused`, but the annotations endpoint still returned `200 OK` with the sensitive annotation data, demonstrating that pausing the public dashboard did not protect the corresponding annotations API.

## Impact
The disclosure exposed personal contact information to unauthorized parties and also exposed the credential required to derive the incident bridge PIN. An attacker with this credential could complete the documented HMAC flow and obtain the bridge PIN, potentially allowing unauthorized participation in or disruption of the incident bridge. The recovered PIN was `BRG-HQ9S-AUAL-WOIT-URKO`.

## Remediation
- Block public annotations endpoints when the corresponding public dashboard share is paused or disabled; enforce the same authorization state across all public dashboard endpoints.
- Never store incident bridge credentials or personal contact details in dashboard annotations or other publicly reachable dashboard content.
- Rotate the exposed `keyid`/`secret` credential and regenerate the incident bridge PIN.
- Invalidate the affected public share token and review access logs for unauthorized use of the annotations endpoint.
- Use dedicated secrets management for bridge credentials and limit credential exposure to only the systems that require it.
- Consider serving incident contact information from authenticated, audited endpoints rather than public dashboards.
