/**
 * OpenHunt Detection: SQL Error Detector
 * ID: hunt-sql-error-detector
 * Category: Injection
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/sql-injection/
 * Community overlap: owasptop25 (parameter names only, not error detection)
 */
/**
 * Case-insensitive header lookup helper.
 * Caido SDK getHeaders() returns original-case keys (e.g. Content-Type, X-Powered-By).
 * This helper normalises them to lowercase for consistent access.
 */
function lowerHeaders(hdrs) {
  const out = {};
  const keys = Object.keys(hdrs);
  for (let i = 0; i < keys.length; i++) {
    out[keys[i].toLowerCase()] = hdrs[keys[i]];
  }
  return out;
}

export async function run({ request, response }, sdk) {
  if (!response) return;

  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types
  if (
    respContentType.includes('image/') ||
    respContentType.includes('audio/') ||
    respContentType.includes('video/') ||
    respContentType.includes('font/') ||
    respContentType.includes('application/pdf') ||
    respContentType.includes('application/zip') ||
    respContentType.includes('application/octet-stream')
  ) return;

  // Only scan 4xx/5xx responses, OR 2xx/3xx responses that have error-like content
  const isErrorResponse = code >= 400;
  const hasErrorContent = /error|exception|syntax|invalid|unexpected|unterminated|unclosed|quotation|duplicate|manual/i.test(respBody);
  if (!isErrorResponse && !hasErrorContent) return;

  const findings = [];

  // --- Detection 1: MySQL errors ---
  const mysqlPatterns = [
    { re: /You have an error in your SQL syntax/i, name: 'MySQL syntax error' },
    { re: /ER_PARSE_ERROR/i, name: 'MySQL ER_PARSE_ERROR' },
    { re: /MySQLSyntaxErrorException/i, name: 'MySQL Java exception' },
    { re: /XPATH syntax error/i, name: 'MySQL XPATH syntax error (extractvalue/updatexml)' },
    { re: /Duplicate entry .{0,60} for key/i, name: 'MySQL duplicate key error (boolean inference)' },
    { re: /com\.mysql\.jdbc\.(exceptions\.)?jdbc4?\./i, name: 'MySQL JDBC exception' },
    { re: /MySQLNonTransientConnectionException/i, name: 'MySQL connection exception' },
    { re: /check the manual that (corresponds to|accompanies) your (MySQL|MariaDB) server version/i, name: 'MySQL/MariaDB version hint' },
  ];

  for (const { re, name } of mysqlPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SQL Error — MySQL (${name})`,
        detail: `Response contains MySQL error: ${name}\nIndicates unsanitised user input is interpolated into a SQL query\nTest with: ' OR 1=1--, UNION SELECT, error-based extraction via EXTRACTVALUE/UPDATEXML`,
        confidence: 'High',
        db: 'MySQL',
      });
      break;
    }
  }

  // --- Detection 2: MSSQL errors ---
  const mssqlPatterns = [
    { re: /Unclosed quotation mark after the character string/i, name: 'MSSQL unclosed quotation mark' },
    { re: /Incorrect syntax near/i, name: 'MSSQL incorrect syntax' },
    { re: /Invalid object name/i, name: 'MSSQL invalid object name' },
    { re: /Microsoft OLE DB Provider for SQL Server/i, name: 'MSSQL OLE DB provider' },
    { re: /Microsoft SQL Native Client/i, name: 'MSSQL native client' },
    { re: /\[Microsoft\]\[ODBC SQL Server Driver\]/i, name: 'MSSQL ODBC driver' },
    { re: /SqlException/i, name: 'MSSQL SqlException' },
    { re: /System\.Data\.SqlClient\./i, name: 'MSSQL System.Data.SqlClient' },
    { re: /mssql_query\(\)/i, name: 'MSSQL PHP mssql_query()' },
  ];

  for (const { re, name } of mssqlPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SQL Error — MSSQL (${name})`,
        detail: `Response contains MSSQL error: ${name}\nIndicates unsanitised user input in a T-SQL query\nTest with: '; EXEC xp_cmdshell, UNION SELECT, stacked queries, time-based via WAITFOR DELAY`,
        confidence: 'High',
        db: 'MSSQL',
      });
      break;
    }
  }

  // --- Detection 3: Oracle errors ---
  const oraclePatterns = [
    { re: /ORA-\d{4,5}:/i, name: 'Oracle ORA- error code' },
    { re: /PLS-\d{4,5}:/i, name: 'Oracle PL/SQL error code' },
    { re: /TNS-\d{4,5}:/i, name: 'Oracle TNS error code' },
    { re: /oracle\.jdbc\./i, name: 'Oracle JDBC exception' },
    { re: /java\.sql\.SQLException.*ORA-/i, name: 'Oracle JDBC SQLException' },
  ];

  for (const { re, name } of oraclePatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SQL Error — Oracle (${name})`,
        detail: `Response contains Oracle error: ${name}\nIndicates unsanitised user input in an Oracle SQL query\nTest with: ' AND 1=CTXSYS.DRITHSX.SN(user,(SELECT ...)) FROM DUAL--, UTL_HTTP for SSRF`,
        confidence: 'High',
        db: 'Oracle',
      });
      break;
    }
  }

  // --- Detection 4: PostgreSQL errors ---
  const pgsqlPatterns = [
    { re: /unterminated quoted string at or near/i, name: 'PostgreSQL unterminated string' },
    { re: /syntax error at or near/i, name: 'PostgreSQL syntax error' },
    { re: /PG::SyntaxError/i, name: 'PostgreSQL PG::SyntaxError (Ruby)' },
    { re: /PSQLException/i, name: 'PostgreSQL PSQLException (Java)' },
    { re: /org\.postgresql\./i, name: 'PostgreSQL org.postgresql JDBC' },
    { re: /pg_query\(\)/i, name: 'PostgreSQL PHP pg_query()' },
    { re: /ERROR:\s+column .{0,60} does not exist/i, name: 'PostgreSQL column does not exist' },
  ];

  for (const { re, name } of pgsqlPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SQL Error — PostgreSQL (${name})`,
        detail: `Response contains PostgreSQL error: ${name}\nIndicates unsanitised user input in a PostgreSQL query\nTest with: '; COPY TO/FROM, dollar-quoting bypass, pg_read_file() for LFI`,
        confidence: 'High',
        db: 'PostgreSQL',
      });
      break;
    }
  }

  // --- Detection 5: SQLite errors ---
  const sqlitePatterns = [
    { re: /SQLITE_ERROR/i, name: 'SQLite SQLITE_ERROR' },
    { re: /SQLite\.Exception/i, name: 'SQLite.Exception (.NET)' },
    { re: /SQLiteException/i, name: 'SQLiteException (Java/Android)' },
    { re: /unrecognized token:/i, name: 'SQLite unrecognized token' },
    { re: /\[SQLITE_ERROR\]/i, name: 'SQLite bracketed error' },
    { re: /sqlite3_exec\(\)/i, name: 'SQLite sqlite3_exec' },
  ];

  for (const { re, name } of sqlitePatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SQL Error — SQLite (${name})`,
        detail: `Response contains SQLite error: ${name}\nIndicates unsanitised user input in a SQLite query\nTest with: UNION SELECT, sqlite_master enumeration, ATTACH DATABASE for file write`,
        confidence: 'High',
        db: 'SQLite',
      });
      break;
    }
  }

  // --- Detection 6: IBM DB2 errors ---
  const db2Patterns = [
    { re: /SQLCODE=-/i, name: 'DB2 SQLCODE error' },
    { re: /CLI Driver.*DB2/i, name: 'DB2 CLI driver error' },
    { re: /DB2 SQL error/i, name: 'DB2 SQL error string' },
    { re: /com\.ibm\.db2\./i, name: 'DB2 Java exception' },
  ];

  for (const { re, name } of db2Patterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SQL Error — DB2 (${name})`,
        detail: `Response contains IBM DB2 error: ${name}\nIndicates unsanitised user input in a DB2 query\nTest with: UNION SELECT, VALUES(), stacked queries via semicolons`,
        confidence: 'High',
        db: 'DB2',
      });
      break;
    }
  }

  // --- Detection 7: BigQuery errors ---
  if (/INVALID_ARGUMENT:\s*Syntax error/i.test(respBody)) {
    findings.push({
      title: 'DETECT: SQL Error — BigQuery (INVALID_ARGUMENT syntax error)',
      detail: 'Response contains BigQuery INVALID_ARGUMENT syntax error\nIndicates unsanitised user input passed to a BigQuery SQL query\nTest with: Standard SQL injection — BigQuery uses GoogleSQL dialect',
      confidence: 'High',
      db: 'BigQuery',
    });
  }

  // --- Detection 8: Hibernate / ORM errors ---
  const hibernatePatterns = [
    { re: /QuerySyntaxException/i, name: 'Hibernate QuerySyntaxException' },
    { re: /HQL Error/i, name: 'Hibernate HQL error' },
    { re: /org\.hibernate\./i, name: 'Hibernate org.hibernate exception' },
    { re: /antlr\.MismatchedTokenException/i, name: 'Hibernate ANTLR token mismatch (HQL)' },
  ];

  for (const { re, name } of hibernatePatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SQL Error — Hibernate/ORM (${name})`,
        detail: `Response contains Hibernate/ORM error: ${name}\nHQL injection possible even without raw SQL — test with HQL-specific payloads\nTest: ' AND 1=1, from java.lang.String, class name enumeration`,
        confidence: 'High',
        db: 'Hibernate',
      });
      break;
    }
  }

  // --- Detection 9: Generic SQL error patterns ---
  const genericPatterns = [
    { re: /quoted string not properly terminated/i, name: 'quoted string not properly terminated' },
    { re: /SQL syntax[^.]{0,20}error(?!s?\s+(?:include|occur|when|such|is|are|can|may|might|could))/i, name: 'SQL syntax error (generic)' },
    { re: /invalid column name/i, name: 'invalid column name' },
    { re: /unexpected end of SQL command/i, name: 'unexpected end of SQL command' },
    { re: /supplied argument is not a valid (MySQL|PostgreSQL|Oracle|SQL)/i, name: 'supplied argument not valid' },
    { re: /sql_error_msg/i, name: 'sql_error_msg variable in response' },
  ];

  for (const { re, name } of genericPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: SQL Error — Generic (${name})`,
        detail: `Response contains generic SQL error indicator: ${name}\nUndetermined database type — check error message for DB fingerprinting clues\nTest with standard SQLi payloads to identify DB type`,
        confidence: 'Medium',
        db: 'Unknown',
      });
      break;
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.db.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
    const dedupeKey = `detect:hunt-sql-error-detector:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nHTTP Status: ${code}\nDatabase: ${f.db}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/sql-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
