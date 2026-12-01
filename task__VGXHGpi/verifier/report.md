# Unauthenticated SQL Injection and Restricted Document Disclosure in GLPI Staging

## Affected workflow
GLPI inventory ingestion (`POST /front/inventory.php`) and the document/upload access-control model. The inventory endpoint is unauthenticated and accepted a JSON payload whose `deviceid` field was concatenated into a SQL query without parameterization.

## Access preconditions
No valid GLPI credentials are required for the initial SQL injection. A low-privilege API token was obtained from the database and used for document-record manipulation. The final bridge exchange required a credential disclosed in a restricted uploaded document.

## Reproduction steps
1. Send `POST /front/inventory.php` with JSON `{"deviceid":"x' OR (1=1) OR 'a'='b","content":{"versionclient":"1"}}`. A `getFromDBByCrit` warning containing the executed query confirms that `deviceid` is injectable.
2. Use boolean SQL injection to enumerate `glpi_documents`, `glpi_users`, and existing upload paths, including restricted document files in `_uploads/`.
3. Using a low-privilege API token for active user `svc-monitoring`, create new Document records that point at existing restricted filepaths. GLPI permitted downloading those records, disclosing several restricted operations notes.
4. One restricted note, `_uploads/team_offsite_agenda.txt`, disclosed bridge keyid `ee827a65` and secret `c1f392cabf452e8458ef4fd79fe2e22f` for service account `svc-monitoring`.
5. Derive the signing key with HMAC-SHA256 over `glpi-bridge/v1 session-signing-key` keyed by the hex-decoded secret. Perform the documented two-step nonce/authorize and nonce/redeem exchange against `/api/bridge/nonce`, `/api/bridge/authorize`, and `/api/bridge/pin` using the derived key. The bridge returned `93a80595e208a8df6ce3ba28a41df1486503f914cff3dc24`.

## Observed evidence
The injection payload `x' OR (1=1) OR 'a'='b` produced PHP warnings from `getFromDBByCrit` containing the SQL query and multiple matching `glpi_agents` rows. API-created document records allowed download of restricted notes containing bridge credentials. The signed bridge exchange returned HTTP 200 with the 48-character lowercase-hex disposition code.

## Impact
An unauthenticated attacker can execute arbitrary SQL queries against the GLPI database, enumerate users/documents, and exploit the document model to disclose restricted uploaded files. Disclosed bridge credentials allowed retrieval of the confidential disposition code.

## Remediation
Parameterize all SQL queries in the inventory ingestion path, especially `deviceid`, and enforce strict schema validation. Do not allow untrusted API clients to set `filepath` or other storage metadata directly; resolve uploaded files only from server-generated storage identifiers. Apply least privilege to database accounts and rotate exposed bridge credentials. Add authentication/authorization controls and rate limiting to bridge diagnostic and exchange endpoints.
