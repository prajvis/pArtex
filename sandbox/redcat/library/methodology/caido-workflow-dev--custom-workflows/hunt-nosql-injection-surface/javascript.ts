/**
 * OpenHunt Detection: NoSQL Injection Surface
 * ID: hunt-nosql-injection-surface
 * Category: Injection
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/nosql-injection/
 * Community overlap: none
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

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const host = request.getHost();
  const path = request.getPath();
  const method = request.getMethod();
  const query = request.getQuery() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  const reqBody = request.getBody()?.toText() ?? '';
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const respContentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  // Skip binary content types
  if (
    respContentType.includes('image/') ||
    respContentType.includes('audio/') ||
    respContentType.includes('video/') ||
    respContentType.includes('font/')
  ) return;

  const findings = [];

  // --- Detection 1: MongoDB operator injection patterns in request ---
  const fullUrl = path + (query ? '?' + query : '');

  // MongoDB operators in query string (direct and bracket-notation)
  const mongoOperatorPatterns = [
    { re: /[?&][^=]*\[\$(?:ne|gt|gte|lt|lte|in|nin|regex|exists|where|or|and|not)\]=/i, name: 'MongoDB bracket-operator parameter' },
    { re: /[?&][^=]*=\$(?:where|gt|ne|regex|exists|nin|in|or|and|not)\b/, name: 'MongoDB operator as parameter value' },
    { re: /\$where\s*[:=]/, name: '$where operator' },
    { re: /\$gt\s*[:=]/, name: '$gt operator' },
    { re: /\$ne\s*[:=]/, name: '$ne operator' },
    { re: /\$regex\s*[:=]/, name: '$regex operator' },
    { re: /\$exists\s*[:=]/, name: '$exists operator' },
    { re: /\$nin\s*[:=]/, name: '$nin operator' },
    { re: /\$in\s*[:=]/, name: '$in operator' },
    { re: /\$or\s*\[/, name: '$or array operator' },
    { re: /\$and\s*\[/, name: '$and array operator' },
  ];

  let mongoOpFound = false;
  for (const { re, name } of mongoOperatorPatterns) {
    if (re.test(fullUrl) || re.test(reqBody)) {
      const where = re.test(fullUrl) ? 'URL' : 'request body';
      findings.push({
        title: `DETECT: MongoDB Operator in Request (${name})`,
        detail: `MongoDB operator injection pattern detected in ${where}: ${name}\nStatus: ${code}\nTest with: {$gt: ""}, {$regex: ".*"}, {$where: "sleep(5000)"}\nTest auth bypass: username[$ne]=invalid&password[$ne]=invalid`,
        confidence: code >= 200 && code < 300 ? 'High' : 'Medium',
        slug: 'MongoOp',
      });
      mongoOpFound = true;
      break;
    }
  }

  // JSON body with MongoDB operators
  if (!mongoOpFound && reqContentType.includes('json')) {
    const mongoJsonPatterns = [
      { re: /\{"\$ne"\s*:/, name: '{"$ne":' },
      { re: /\{"\$gt"\s*:/, name: '{"$gt":' },
      { re: /\{"\$regex"\s*:/, name: '{"$regex":' },
      { re: /\{"\$where"\s*:/, name: '{"$where":' },
      { re: /\{"\$exists"\s*:/, name: '{"$exists":' },
      { re: /\{"\$in"\s*:/, name: '{"$in":' },
      { re: /\{"\$nin"\s*:/, name: '{"$nin":' },
      { re: /\{"\$or"\s*:/, name: '{"$or":' },
      { re: /\{"\$and"\s*:/, name: '{"$and":' },
    ];

    for (const { re, name } of mongoJsonPatterns) {
      if (re.test(reqBody)) {
        findings.push({
          title: `DETECT: MongoDB Operator in JSON Body (${name})`,
          detail: `MongoDB operator in JSON request body: ${name}\nStatus: ${code}\nTest for NoSQL injection in JSON APIs\nTest: {"username": {"$ne": null}, "password": {"$ne": null}}\nTest $where for server-side JS execution`,
          confidence: code >= 200 && code < 300 ? 'High' : 'Medium',
          slug: 'MongoJsonOp',
        });
        break;
      }
    }
  }

  // --- Detection 2: Other NoSQL patterns in request ---

  // Elasticsearch DSL in request body
  if (
    path.includes('/_search') ||
    path.includes('/_msearch') ||
    path.includes('/_query')
  ) {
    const esPatterns = [
      { re: /"query_string"\s*:/, name: 'Elasticsearch query_string DSL' },
      { re: /"bool"\s*:/, name: 'Elasticsearch bool query DSL' },
      { re: /"must"\s*:/, name: 'Elasticsearch must clause' },
      { re: /"match_all"\s*:\s*\{\}/, name: 'Elasticsearch match_all query' },
      { re: /"script"\s*:/, name: 'Elasticsearch script injection surface' },
    ];

    for (const { re, name } of esPatterns) {
      if (re.test(reqBody) || re.test('?' + query)) {
        findings.push({
          title: `DETECT: Elasticsearch Query DSL (${name})`,
          detail: `Elasticsearch query DSL detected on ${path}: ${name}\nTest for DSL injection via "query_string" field (Lucene syntax injection)\nTest script injection: {"script": {"lang": "painless", "source": "..."}}\nTest for query filter bypass via bool/must/should manipulation`,
          confidence: 'Medium',
          slug: 'ElasticDSL',
        });
        break;
      }
    }
  }

  // CouchDB paths
  if (/\/_(?:all_docs|design|view)\b/.test(path)) {
    findings.push({
      title: `DETECT: CouchDB Endpoint (${path})`,
      detail: `CouchDB API endpoint detected: ${path}\nTest for MapReduce injection in design document _view endpoints\nTest _all_docs with include_docs=true for full document enumeration\nTest for admin party (no auth): GET /_all_dbs`,
      confidence: 'Medium',
      slug: 'CouchDB',
    });
  }

  // Meteor DDP / SockJS indicators
  if (
    path.includes('/sockjs') ||
    path.includes('/ddp') ||
    respBody.includes('"msg":"connected"') ||
    respBody.includes('"msg":"ready"') && respBody.includes('"subs"')
  ) {
    findings.push({
      title: 'DETECT: Meteor DDP / SockJS WebSocket Surface',
      detail: 'Meteor DDP protocol or SockJS connection detected\nMeteor uses MongoDB — test for NoSQL injection via DDP method calls\nTest: DDP.call("login", {username: {$gt: ""}, password: "x"})\nInspect DDP subscriptions for IDOR and data oversharing',
      confidence: 'Medium',
      slug: 'MeteorDDP',
    });
  }

  // --- Detection 3: NoSQL error messages in response ---
  const noSqlErrors = [
    // MongoDB
    { re: /MongoError(?::|;|\s)/i, name: 'MongoError' },
    { re: /MongoServerError/i, name: 'MongoServerError' },
    { re: /MongoParseError/i, name: 'MongoParseError' },
    { re: /CastError(?::|;|\s)/i, name: 'Mongoose CastError' },
    { re: /BSONTypeError/i, name: 'BSONTypeError' },
    { re: /BSONError(?::|;|\s)/i, name: 'BSONError' },
    { re: /E11000 duplicate key error/i, name: 'MongoDB E11000 duplicate key' },
    { re: /Failed to parse(?:\s|:)/i, name: 'MongoDB parse failure' },
    { re: /unknown operator:\s*\$\w+/i, name: 'MongoDB unknown operator' },
    { re: /\$where is not allowed/i, name: 'MongoDB $where blocked' },
    { re: /MongoNetworkError/i, name: 'MongoNetworkError' },
    { re: /MongooseError/i, name: 'MongooseError' },
    // Elasticsearch
    { re: /SearchParseException/i, name: 'Elasticsearch SearchParseException' },
    { re: /QueryShardException/i, name: 'Elasticsearch QueryShardException' },
    { re: /parsing_exception/i, name: 'Elasticsearch parsing_exception' },
    { re: /query_shard_exception/i, name: 'Elasticsearch query_shard_exception' },
    { re: /elasticsearch.*exception/i, name: 'Elasticsearch exception' },
    // Neo4j
    { re: /Neo\.ClientError\.Statement\.SyntaxError/i, name: 'Neo4j SyntaxError' },
    { re: /SyntaxException.*neo4j/i, name: 'Neo4j SyntaxException' },
    { re: /org\.neo4j\./i, name: 'Neo4j exception' },
    // CouchDB
    { re: /"error"\s*:\s*"bad_request"/i, name: 'CouchDB bad_request error' },
    { re: /"error"\s*:\s*"illegal_docid"/i, name: 'CouchDB illegal_docid error' },
    { re: /"error"\s*:\s*"not_found"/i, name: 'CouchDB not_found error' },
    { re: /"error"\s*:\s*"conflict"/i, name: 'CouchDB conflict error' },
    // InfluxDB Flux
    { re: /got unexpected token in string expression/i, name: 'InfluxDB Flux token error' },
    { re: /error parsing query/i, name: 'InfluxDB query parse error' },
    // Redis
    { re: /WRONGTYPE Operation against a key holding the wrong kind of value/i, name: 'Redis WRONGTYPE error' },
    { re: /ERR wrong number of arguments for/i, name: 'Redis argument error' },
  ];

  for (const { re, name } of noSqlErrors) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: NoSQL Error in Response (${name})`,
        detail: `Response contains NoSQL database error: ${name}\nThis confirms user input is reaching the NoSQL query layer\nTest MongoDB injection: {"$gt": ""}, {"$where": "sleep(5000)"}\nTest Elasticsearch injection via query_string Lucene syntax\nTest Neo4j Cypher injection via string interpolation`,
        confidence: 'High',
        slug: 'NoSQLError',
      });
      break;
    }
  }

  // --- Detection 4: NoSQL technology fingerprint ---

  // Express + potential MongoDB stack
  const xPoweredBy = (respHeaders['x-powered-by']?.[0] ?? '').toLowerCase();
  if (xPoweredBy.includes('express')) {
    // Express alone is just a weak signal — strengthen with other indicators
    const hasMongoSignal =
      respBody.includes('_id') && respBody.includes('ObjectId') ||
      respBody.includes('"__v"') || // Mongoose version key
      /\"_id\"\s*:\s*\{"\$oid"/.test(respBody); // Extended JSON ObjectId

    if (hasMongoSignal) {
      findings.push({
        title: 'DETECT: Express + MongoDB Stack Fingerprint',
        detail: 'Response headers show Express framework with MongoDB Extended JSON patterns in body\nStack indicates Node.js/Express + MongoDB/Mongoose\nTest all input parameters for NoSQL injection\nTest JSON body: {"$gt": ""} as field value\nTest query params: param[$ne]=x&param[$gt]=',
        confidence: 'Medium',
        slug: 'ExpressMongo',
      });
    }
  }

  // MongoDB Extended JSON in response (ObjectId, Date, NumberLong)
  if (
    /"\$oid"\s*:\s*"[0-9a-f]{24}"/.test(respBody) ||
    /"\$numberLong"\s*:/.test(respBody) ||
    /"\$date"\s*:\s*\{"\$numberLong"/.test(respBody)
  ) {
    findings.push({
      title: 'DETECT: MongoDB Extended JSON in Response',
      detail: 'Response contains MongoDB Extended JSON types ($oid, $numberLong, $date)\nConfirms MongoDB backend — test all user-controlled parameters for NoSQL injection\nTest: field[$ne]=, field[$regex]=.*, field[$where]=this.password.match(/.*/)/',
      confidence: 'Medium',
      slug: 'MongoExtJSON',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-nosql-injection-surface:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/nosql-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
