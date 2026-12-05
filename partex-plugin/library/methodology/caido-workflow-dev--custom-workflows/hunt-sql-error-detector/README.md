# SQL Error Detector

**ID:** `hunt-sql-error-detector`
**Category:** Injection
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Identifies database error messages in HTTP responses that indicate unsanitised user input is being interpolated into SQL queries. Covers nine database families: MySQL (syntax errors, XPATH errors, duplicate key errors, JDBC exceptions), MSSQL (unclosed quotation marks, OLE DB provider strings, ODBC driver banners, SqlException), Oracle (ORA-/PLS-/TNS- error codes, JDBC exceptions), PostgreSQL (unterminated string errors, PG::SyntaxError, PSQLException, org.postgresql), SQLite (SQLITE_ERROR, SQLiteException, unrecognized token), IBM DB2 (SQLCODE=-, CLI Driver strings), BigQuery (INVALID_ARGUMENT syntax errors), Hibernate/ORM (QuerySyntaxException, HQL errors, org.hibernate), and generic SQL error strings. References `skills/sql-injection/`.

## Detection criteria

- **MySQL:** `You have an error in your SQL syntax`, `ER_PARSE_ERROR`, `MySQLSyntaxErrorException`, `XPATH syntax error`, `Duplicate entry ... for key`, MySQL JDBC class names, `check the manual that corresponds to your MySQL server version`
- **MSSQL:** `Unclosed quotation mark after the character string`, `Incorrect syntax near`, `Invalid object name`, `Microsoft OLE DB Provider for SQL Server`, `Microsoft SQL Native Client`, `[Microsoft][ODBC SQL Server Driver]`, `SqlException`, `System.Data.SqlClient`
- **Oracle:** `ORA-\d{4,5}:`, `PLS-\d{4,5}:`, `TNS-\d{4,5}:`, `oracle.jdbc`, `java.sql.SQLException.*ORA-`
- **PostgreSQL:** `unterminated quoted string at or near`, `syntax error at or near`, `PG::SyntaxError`, `PSQLException`, `org.postgresql`, `ERROR: column ... does not exist`
- **SQLite:** `SQLITE_ERROR`, `SQLite.Exception`, `SQLiteException`, `unrecognized token:`, `[SQLITE_ERROR]`
- **DB2:** `SQLCODE=-`, `CLI Driver.*DB2`, `DB2 SQL error`, `com.ibm.db2`
- **BigQuery:** `INVALID_ARGUMENT: Syntax error`
- **Hibernate:** `QuerySyntaxException`, `HQL Error`, `org.hibernate`, `antlr.MismatchedTokenException`
- **Generic:** `quoted string not properly terminated`, `SQL syntax.*error`, `invalid column name`, `unexpected end of SQL command`
- **Scope:** Only scans 4xx/5xx responses, or 200–399 responses that contain error-like keywords

## Signal output

- **Title:** `DETECT: SQL Error — <DB> (<error type>)`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-sql-error-detector:<host>:<path>:<db-slug>`

## False positive rate

**Very low** — all patterns match specific, verbatim database error strings that are not present in normal application responses. The `syntax error at or near` PostgreSQL pattern has slightly higher FP potential in apps that reflect text back, but the scoping guard (4xx/5xx or error-keyword filter on 2xx) reduces noise significantly. The `invalid column name` and generic patterns are Medium confidence.

## Next steps

- **MySQL:** Test `' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version())))--` for error-based extraction; `' UNION SELECT 1,2,3--` for data extraction
- **MSSQL:** Test `'; WAITFOR DELAY '0:0:5'--` for blind time-based; `'; EXEC xp_cmdshell('whoami')--` for RCE (if stacked queries allowed)
- **Oracle:** Test `' AND 1=CTXSYS.DRITHSX.SN(user,(SELECT banner FROM v$version WHERE rownum=1))--`; `UTL_HTTP` for out-of-band SSRF
- **PostgreSQL:** Test `'; SELECT pg_sleep(5)--` for time-based; `pg_read_file('/etc/passwd')` for LFI (if superuser)
- **SQLite:** Test `UNION SELECT sqlite_version(),sqlite_master,NULL`; `ATTACH DATABASE '/var/www/shell.php' AS loot`
- **Hibernate:** Test HQL-specific payloads — standard SQL comments may not work; use `' and '1'='1` style

## Community workflow overlap

The OWASP Top 25 community workflow flags parameter names commonly associated with SQL injection but does not scan response bodies for database error messages. This workflow is complementary and non-overlapping.
