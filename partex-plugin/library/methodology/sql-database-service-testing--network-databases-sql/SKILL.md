---
name: network-databases-sql
description: >
  SQL database service pentesting for authorized internal assessments: MSSQL,
  MySQL, PostgreSQL, Oracle TNS/listener, HSQLDB, and H2. Covers versioning,
  authentication posture, safe read-only query proof, listing databases/users and
  permissions, evidence capture, and gated boundaries for dangerous features such
  as xp_cmdshell, MySQL UDF/file writes, PostgreSQL COPY PROGRAM, and Oracle
  extproc.
  Triggers: SQL database services, MSSQL, Microsoft SQL Server, MySQL,
  PostgreSQL, Postgres, Oracle TNS, Oracle listener, HSQLDB, H2 database,
  sqlcmd, sqsh, mssqlclient.py, mysql client, psql, odat, tnscmd, xp_cmdshell,
  UDF, COPY PROGRAM, database auth posture.
version: 1.0.0
action_class: active_recon
gate_required: soft
maturity_level: practical_v1
review_status: peer_reviewed
---
# SQL Database Network Service Testing

> Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.

## Philosophy
SQL database testing is an authorization and data-minimization exercise. A DB port can expose crown-jewel data, privileged server-side execution paths, and reusable credentials. The safe workflow is **fingerprint, authenticate only as approved, run read-only proof, enumerate posture, then gate before any write or command primitive**.

Default posture:
1. **Authorized internal assessments only.** Confirm hosts/ports, window, source IP/VPN, credential rules, and data-handling requirements.
2. **Service proof before SQL.** Validate DBMS/version with protocol behavior before logging in or mapping CVEs.
3. **Read-only evidence first.** Prefer version/current user/database/role metadata; do not dump business rows.
4. **Dangerous features are gates.** `xp_cmdshell`, MySQL `FILE`/UDF, PostgreSQL `COPY PROGRAM`, Oracle `extproc`, and H2/HSQLDB script/alias primitives are not routine enumeration.
5. **Stop on secrets or admin.** DBA/sysadmin/superuser, OS file access, command execution, or sensitive rows require explicit next-step authorization.

---
## Phase 0 — Scope, Workspace, and Evidence Model
```bash
mkdir -p db-sql/{raw,nmap,banners,tls,auth,queries,oracle,mssql,mysql,postgres,h2-hsqldb,evidence}
cat > db-sql/evidence/scope.txt <<'EOF'
Engagement: <CLIENT>
Window/source: <YYYY-MM-DD HH:MM TZ> / <VPN_IP_OR_JUMPBOX>
Authorized DB targets: <CIDR/FQDN/IP_LIST:PORTS>
Allowed credentials: <none|provided users|default check approved|spray approved?>
Out-of-scope: <writes|destructive queries|data dumping|bruteforce|RCE|OS file access|pivoting|other>
EOF
```
Evidence rules:
- Save raw Nmap/tool output unchanged; keep redacted notes separately.
- Record command, timestamp, source host, target, DBMS, authenticated user, and client/tool version.
- Redact passwords, hashes, connection strings, table rows, personal data, and application secrets.
- Prove exposure with metadata (`database/schema/table names`, counts, roles), not row contents.
- Use protected files or prompts for credentials; avoid shell history leakage.

---
## Phase 1 — Identify SQL Services and Ports
SQL services often run on non-standard ports; route by protocol behavior, not port alone.

| DBMS | Common ports | Initial signals |
|---|---:|---|
| MSSQL / SQL Server | 1433/tcp, 1434/udp | TDS handshake, `ms-sql-*` NSE, named instances |
| MySQL / MariaDB | 3306/tcp | greeting packet, auth plugin, `mysql-info` NSE |
| PostgreSQL | 5432/tcp | startup response, SSL negotiation, `pgsql-info` |
| Oracle TNS/listener | 1521/1522/1529/tcp | TNS listener status, SID/service names |
| HSQLDB | 9001/tcp | HSQLDB Java server banner |
| H2 | 9092/tcp, 8082/web | H2 TCP service or web console title |

```bash
nmap -sV -sC -n -Pn -p 1433,1434,3306,5432,1521,1522,1529,9001,9092,8082 \
  --version-light -oA db-sql/nmap/db_baseline <TARGET>
nmap -sU -sV -n -Pn -p 1434 --script ms-sql-info \
  -oA db-sql/nmap/mssql_browser_<TARGET> <TARGET>
```
NSE discipline:
- Prefer safe metadata scripts: `mysql-info`, `pgsql-info`, `ms-sql-info`, `oracle-tns-version`.
- `ms-sql-empty-password`, `oracle-sid-brute`, ODAT guessing, and default-account checks require explicit auth-testing scope.
- Avoid wildcard `*brute*`, intrusive, DoS, or exploit scripts unless RoE permits them.

---
## Phase 2 — Version and Auth Posture Without Credentials
```bash
nc -nv <TARGET> <PORT> | tee db-sql/banners/<TARGET>_<PORT>_nc.txt
openssl s_client -connect <TARGET>:<PORT> -servername <FQDN> </dev/null 2>&1 \
  | tee db-sql/tls/<TARGET>_<PORT>_s_client.txt
nmap --script mysql-info -p3306 <TARGET> -oA db-sql/nmap/mysql_info_<TARGET>
nmap --script pgsql-info -p5432 <TARGET> -oA db-sql/nmap/pgsql_info_<TARGET>
nmap --script ms-sql-info -p1433 <TARGET> -oA db-sql/nmap/mssql_info_<TARGET>
nmap --script oracle-tns-version -p1521 <TARGET> -oA db-sql/nmap/oracle_tns_<TARGET>
```
Auth posture checklist:
- Is the DB reachable from user or Internet-adjacent subnets where it should not be?
- Does unauthenticated metadata reveal versions, hostnames, instance names, domain names, or SIDs?
- Does the service permit cleartext authentication or weak TLS for sensitive paths?
- Are default accounts plausible (`sa`, `root`, `postgres`, Oracle sample schemas, H2 admin), and is testing approved?
- Is the engagement limited to one provided credential proof, or is password testing explicitly authorized?

---
## Phase 3 — Credential Handling and Safe Login Proof
Use approved credentials only. A successful login proves access; it does not authorize broad browsing.
```bash
umask 077
cat > db-sql/auth/db.env <<'EOF'
DB_HOST=<TARGET>
DB_PORT=<PORT>
DB_USER=<USER>
DB_PASS='<PASSWORD>'
DB_NAME=<DATABASE_OR_SERVICE>
EOF
( sqlcmd -? 2>&1 | head -5; sqsh -v 2>&1 | head -5; mysql --version; psql --version ) \
  | tee db-sql/evidence/client_versions.txt
```
Safe proof goals: login success/failure, current user, current database, server version, role flags, and one connection per approved credential unless broader testing is in scope. Stop and gate if the account is DBA/sysadmin/superuser or exposes sensitive data.

---
## Phase 4 — MSSQL / Microsoft SQL Server
MSSQL often links to AD identities and OS command paths. Keep proof read-only unless gated.
```bash
mssqlclient.py '<DOMAIN>/<USER>:<PASSWORD>@<TARGET>' -db <DB> -port 1433
mssqlclient.py '<USER>:<PASSWORD>@<TARGET>' -port 1433
sqlcmd -S <TARGET>,1433 -U <USER> -P '<PASSWORD>' -C \
  -Q "SELECT @@VERSION AS version, SYSTEM_USER AS login_name, DB_NAME() AS db_name;"
sqsh -S <TARGET>:1433 -U <USER> -P '<PASSWORD>' -C "SELECT @@version; SELECT SYSTEM_USER;"
```
Read-only queries:
```sql
SELECT @@VERSION AS version;
SELECT SYSTEM_USER AS login_name, ORIGINAL_LOGIN() AS original_login, USER_NAME() AS db_user;
SELECT name, database_id, create_date FROM sys.databases ORDER BY name;
SELECT IS_SRVROLEMEMBER('sysadmin') AS is_sysadmin, IS_SRVROLEMEMBER('securityadmin') AS is_securityadmin;
SELECT name, type_desc, is_disabled FROM sys.server_principals WHERE type IN ('S','U','G') ORDER BY name;
```
Gated MSSQL boundaries:
- Reading whether `xp_cmdshell` exists/enabled may be metadata; enabling or executing it is **RCE**.
- `sp_configure`, SQL Agent jobs, OLE automation, CLR assemblies, linked servers, `xp_dirtree`/UNC callbacks, and hash capture require approval.
- AD-aware MSSQL abuse routes to AD skills; this skill records service posture and stops.

---
## Phase 5 — MySQL / MariaDB
```bash
mysql -h <TARGET> -P 3306 -u <USER> -p --ssl-mode=PREFERRED \
  -e "SELECT VERSION() AS version, CURRENT_USER() AS current_user, DATABASE() AS db_name;"
mysql -h <TARGET> -P 3306 -u <USER> -p --batch --raw \
  -e "SHOW DATABASES; SHOW GRANTS FOR CURRENT_USER();" | tee db-sql/mysql/<TARGET>_metadata.tsv
```
Read-only queries:
```sql
SELECT VERSION(), @@version_comment, @@hostname;
SELECT CURRENT_USER(), USER();
SHOW DATABASES;
SHOW GRANTS FOR CURRENT_USER();
SELECT GRANTEE, PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.USER_PRIVILEGES ORDER BY GRANTEE, PRIVILEGE_TYPE;
```
Gated MySQL boundaries:
- `FILE` privilege, `secure_file_priv`, `LOAD_FILE()`, `SELECT ... INTO OUTFILE`, plugin directory writes, and UDF loading can become file read/write or RCE.
- Avoid `SHOW PROCESSLIST` and application SQL text unless approved; it often reveals secrets.
- Do not collect `mysql.user` hashes unless credential exposure is explicitly in scope.

---
## Phase 6 — PostgreSQL
```bash
PGPASSWORD='***' psql "host=<TARGET> port=5432 user=<USER> dbname=<DB> sslmode=prefer" \
  -c "SELECT version(), current_user, current_database();"
PGPASSWORD='***' psql "host=<TARGET> port=5432 user=<USER> dbname=<DB> sslmode=prefer" \
  -Atc "SELECT datname FROM pg_database WHERE datistemplate=false ORDER BY datname;" \
  | tee db-sql/postgres/<TARGET>_databases.txt
```
Read-only queries:
```sql
SELECT version();
SELECT current_user, session_user, current_database();
SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls FROM pg_roles ORDER BY rolname;
SELECT datname, datallowconn FROM pg_database ORDER BY datname;
SELECT nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg_%' ORDER BY nspname;
```
Gated PostgreSQL boundaries: `COPY ... TO/FROM PROGRAM`, `CREATE EXTENSION`, untrusted languages, large-object file writes, `pg_read_file`, `pg_ls_dir`, superuser role changes, and replication/logical decoding are gates.

---
## Phase 7 — Oracle TNS / Listener
Start with listener/service-name discovery. SID guessing and ODAT modules can be noisy and must be scoped.
```bash
tnscmd10g status -h <TARGET> -p 1521 | tee db-sql/oracle/<TARGET>_tns_status.txt
odat all -s <TARGET> -p 1521 --timeout 5 | tee db-sql/oracle/<TARGET>_odat_summary.txt
odat sidguesser -s <TARGET> -p 1521 --sids-file <APPROVED_SMALL_LIST> \
  | tee db-sql/oracle/<TARGET>_sidguess.txt
```
Authenticated read-only queries:
```sql
SELECT * FROM v$version;
SELECT user FROM dual;
SELECT username, account_status FROM all_users ORDER BY username;
SELECT owner, table_name FROM all_tables WHERE owner NOT IN ('SYS','SYSTEM') FETCH FIRST 50 ROWS ONLY;
SELECT * FROM session_privs ORDER BY privilege;
```
Gated Oracle boundaries: default password checks, SID brute force, `UTL_HTTP`/`UTL_INADDR` callbacks, Java stored procedures, DBMS scheduler jobs, `extproc`, file read/write, and ODAT exploitation modules require approval. If listener allows remote administration or no-password control, preserve status evidence and stop.

---
## Phase 8 — HSQLDB and H2
Embedded Java databases are often close to application state; keep checks minimal.
```bash
nmap -sV -n -Pn -p 9001,9092,8082 <TARGET> -oA db-sql/nmap/java_db_<TARGET>
curl -skI http://<TARGET>:8082/ | tee db-sql/h2-hsqldb/<TARGET>_h2_headers.txt
curl -sk http://<TARGET>:8082/ | head -80 | tee db-sql/h2-hsqldb/<TARGET>_h2_landing.txt
```
Safe boundaries:
- H2 console login, JDBC URL manipulation, `INIT=RUNSCRIPT`, alias creation, and file-backed DB access can become code execution or file access; gate before testing.
- HSQLDB `SCRIPT`, `CREATE ALIAS`, text table/file features, and shutdown/checkpoint commands can alter state; avoid without approval.
- If a console is exposed without authentication, capture headers/title and one redacted page proof, then stop before connecting to application databases.

---
## Phase 9 — Normalize Findings and Gates
```bash
cat > db-sql/evidence/db-findings.csv <<'EOF'
host,port,dbms,auth_state,version,user,privilege_summary,evidence,gate_required,status
<TARGET>,5432,PostgreSQL,provided credential,15.x,app_ro,no superuser,db-sql/postgres/<TARGET>_databases.txt,none,metadata-only
<TARGET>,1433,MSSQL,provided credential,SQL Server 2019,DOMAIN\\svc_sql,sysadmin,db-sql/mssql/<TARGET>_roles.txt,xp_cmdshell/agent/linked-server gate,stop
EOF
find db-sql -type f \( -name '*.nmap' -o -name '*.txt' -o -name '*.tsv' -o -name '*.csv' \) \
  ! -path '*/auth/*' -print | sort > db-sql/evidence/artifact-index.txt
```
Finding categories: **exposure** (reachable from unauthorized subnet), **weak auth posture** (default/blank/shared admin/cleartext), **excessive privilege** (DBA/sysadmin/superuser/FILE/replication), **dangerous feature enabled**, and **sensitive metadata leak**. Report whether access was unauthenticated, one approved credential proof, or authorized password testing; include sanitized evidence paths and avoid raw data rows.

---
## Phase 10 — Stop Conditions and High-Risk Gates
Stop and ask for explicit authorization when the next step would:
1. Run or enable OS command execution (`xp_cmdshell`, Agent job, `COPY PROGRAM`, Oracle scheduler/extproc/Java, H2 alias/INIT, HSQLDB alias).
2. Read or write OS files (`LOAD_FILE`, `INTO OUTFILE`, `pg_read_file`, Oracle UTL_FILE, external tables, exports).
3. Dump table rows, password hashes, connection strings, application secrets, or customer data.
4. Perform password spraying, SID/user brute force, default credential sweeps, or credential reuse testing at scale.
5. Make outbound callbacks (`xp_dirtree` UNC, Oracle UTL network packages, DNS/HTTP OOB) or pivot through the DB server.
6. Change configuration, roles, grants, stored procedures, extensions, jobs, linked servers, or database state.

Gate note template:
```text
Observed: <host:port DBMS condition>
Proof captured: <artifact path>
Current user/privilege: <sanitized>
Risk of next step: <write/RCE/secrets/OOB/auth-scale/pivot>
Requested authorization: <specific next command or specialist workflow>
```

---
## MITRE ATT&CK Mapping

| Technique | ATT&CK ID |
|-----------|-----------|
| Network Service Discovery | T1046 |
| Remote System Discovery | T1018 |
| Software Discovery | T1518 |
| Valid Accounts | T1078 |
| Data from Information Repositories | T1213 |
| Command and Scripting Interpreter | T1059 |
| Server Software Component: SQL Stored Procedures | T1505.001 |

---
## Pitfalls
1. **Confusing auth proof with data access approval.** A DB login is a gate; it does not authorize dumping tables.
2. **Running brute-force helpers by habit.** ODAT guessing, `oracle-sid-brute`, default checks, and Hydra-style testing are password attacks unless scoped.
3. **Trusting version banners blindly.** Managed services, backports, and compatibility modes can break banner-to-CVE mapping.
4. **Leaking secrets in command history.** Prefer protected env files, prompts, or vault-backed execution.
5. **Enabling dangerous features to test them.** Turning on `xp_cmdshell`, creating UDFs/extensions, or adding H2 aliases changes state.
6. **Over-collecting metadata.** Rows, hashes, SQL text, and process lists often reveal regulated data or secrets.
7. **Ignoring network context.** The same DB exposure differs from a jumpbox, workstation VLAN, or Internet path.
8. **Weakening security silently.** `TrustServerCertificate`, `sslmode=disable`, or `--ssl-mode=DISABLED` must be documented when required.

---
## OPSEC Notes
- **Noise/rate:** Nmap NSE, ODAT, SQL auth, metadata queries, broad SID guessing, and repeated failures are visible in DB audit logs and network telemetry; use targeted host:port probes.
- **Credentials/data:** Treat DB credentials as high-value, mask command lines, keep artifacts private until redacted, and stop when metadata proves impact.
- **State safety:** Avoid `CREATE`, `ALTER`, `DROP`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `GRANT`, `RECONFIGURE`, `COPY PROGRAM`, file writes, and job creation without an approved gate.
- **Egress:** OOB probes and UNC callbacks can cross network boundaries and trigger credential leakage; treat them as exploitation.

---
## Detection Note (Blue Team)
Defenders can detect this workflow through targeted Nmap version/NSE probes on SQL ports, MSSQL Browser UDP requests, MySQL/PostgreSQL/Oracle handshakes, TLS negotiation on DB ports, failed and successful DB logins from assessment hosts, metadata queries against system catalogs (`sys.databases`, `mysql.user`, `pg_roles`, Oracle `all_users`/`session_privs`), ODAT or TNS listener commands, and short-lived sessions that request only version/user/role information. High-fidelity alerts include non-DB-admin source subnets connecting to database ports, repeated login failures or SID guesses, access to dangerous feature settings (`xp_cmdshell`, `sp_configure`, `COPY PROGRAM`, UDF/plugin paths, Oracle scheduler/extproc), outbound SMB/DNS/HTTP callbacks from database servers, and any DDL/DCL statements from unexpected users during a testing window.

---
## Sources
Catalog and corpus paths: `/root/knowledge-base/kb-normalized-hermes/catalog-network.md`; HackTricks normalized sources for MSSQL user types, MySQL, PostgreSQL, Oracle listener, HSQLDB, and H2 Java SQL database under `/root/knowledge-base/kb-normalized/hacktricks/hacktricks/src/network-services-pentesting/`.
