/**
 * OpenHunt Detection: Deserialization Surface Mapper
 * ID: hunt-deserialization-surface
 * Category: Injection
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/insecure-deserialization/
 * Community overlap: detect-viewstate (covers __VIEWSTATE presence; we extend with full deserialization format detection)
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
  const reqBody = request.getBody()?.toText() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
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

  // Collect all request value sources to scan for serialized object prefixes
  // Cookies
  const cookieHeader = reqHeaders['cookie']?.[0] ?? '';
  const cookies = [];
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx !== -1) {
      cookies.push({
        name: trimmed.substring(0, eqIdx).trim(),
        value: trimmed.substring(eqIdx + 1).trim(),
      });
    }
  }

  // --- Detection 1: Java serialized object (rO0AB prefix) ---
  // Check cookies, query params, POST body values
  const javaSerialPrefix = /rO0AB/;

  let javaSerialSource = '';
  for (const { name: cookieName, value: cookieVal } of cookies) {
    if (javaSerialPrefix.test(cookieVal)) {
      javaSerialSource = `cookie: ${cookieName}`;
      break;
    }
  }

  if (!javaSerialSource) {
    const allValues = [...query.split('&'), ...reqBody.split('&')];
    for (const pair of allValues) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1 && javaSerialPrefix.test(pair.substring(eqIdx + 1))) {
        javaSerialSource = `parameter: ${pair.substring(0, eqIdx)}`;
        break;
      }
    }
  }

  if (!javaSerialSource && javaSerialPrefix.test(reqBody)) {
    javaSerialSource = 'request body';
  }

  if (javaSerialSource) {
    findings.push({
      title: 'DETECT: Java Serialized Object in Request (rO0AB)',
      detail: `Java serialized object base64 prefix "rO0AB" detected in ${javaSerialSource}\nThis is the magic bytes for Java ObjectInputStream serialization\nTest with ysoserial payloads for gadget chains: CommonsCollections, Spring, Groovy\nCheck if deserialization occurs before authentication`,
      confidence: 'High',
      slug: 'JavaSerial',
    });
  }

  // --- Detection 2: GZip+Java serialized object (H4sIAAAAAAAAAJ prefix) ---
  const gzipSerialPrefix = /H4sIAAAAAAAAAJ/;
  let gzipSerialSource = '';

  for (const { name: cookieName, value: cookieVal } of cookies) {
    if (gzipSerialPrefix.test(cookieVal)) {
      gzipSerialSource = `cookie: ${cookieName}`;
      break;
    }
  }

  if (!gzipSerialSource) {
    const allValues = [...query.split('&'), ...reqBody.split('&')];
    for (const pair of allValues) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1 && gzipSerialPrefix.test(pair.substring(eqIdx + 1))) {
        gzipSerialSource = `parameter: ${pair.substring(0, eqIdx)}`;
        break;
      }
    }
  }

  if (!gzipSerialSource && gzipSerialPrefix.test(reqBody)) {
    gzipSerialSource = 'request body';
  }

  if (gzipSerialSource) {
    findings.push({
      title: 'DETECT: GZip-Compressed Java Serialized Object in Request',
      detail: `GZip+Base64 serialized object prefix "H4sIAAAAAAAAAJ" detected in ${gzipSerialSource}\nIndicates GZip-wrapped Java ObjectInputStream serialization\nTest with ysoserial with GZip wrapping, or Java deserialization frameworks (XStream, Kryo)\nCheck classpath for available gadget chains`,
      confidence: 'High',
      slug: 'GzipJavaSerial',
    });
  }

  // --- Detection 3: Content-Type indicating Java serialization ---
  if (
    reqContentType.includes('application/x-java-serialized-object') ||
    reqContentType.includes('application/x-java-object')
  ) {
    findings.push({
      title: 'DETECT: Java Serialization Content-Type in Request',
      detail: `Request Content-Type "${reqContentType}" explicitly signals Java serialization\nEndpoint is designed to deserialize Java objects\nTest with ysoserial payloads for all available gadget chains\nCheck for JMX, RMI, or custom deserialization endpoints`,
      confidence: 'High',
      slug: 'JavaSerialCT',
    });
  }

  // --- Detection 4: Apache Shiro rememberMe cookie ---
  const shiroCookie = cookies.find((c) => c.name === 'rememberMe');
  if (shiroCookie) {
    findings.push({
      title: 'DETECT: Apache Shiro rememberMe Cookie (Deserialization Target)',
      detail: `Apache Shiro "rememberMe" cookie detected\nShiro deserializes this cookie value using Java ObjectInputStream after AES decryption\nTest with known default Shiro keys (kPH+bIxk5D2deZiIxcaaaA==, etc.)\nUse shiro-exploit or ysoserial to generate payloads encrypted with default key\nCVE-2016-4437 and variants affect versions before 1.2.5`,
      confidence: 'High',
      slug: 'ShiroRememberMe',
    });
  }

  // --- Detection 5: PHP serialized objects in request ---
  const phpObjectRe = /O:\d+:"[^"]+"/;
  const phpArrayRe = /a:\d+:\{/;

  let phpSerialSource = '';
  for (const { name: cookieName, value: cookieVal } of cookies) {
    if (phpObjectRe.test(cookieVal) || phpArrayRe.test(cookieVal)) {
      phpSerialSource = `cookie: ${cookieName}`;
      break;
    }
  }

  if (!phpSerialSource) {
    const allValues = [...query.split('&'), ...reqBody.split('&')];
    for (const pair of allValues) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1) {
        const val = pair.substring(eqIdx + 1);
        if (phpObjectRe.test(val) || phpArrayRe.test(val)) {
          phpSerialSource = `parameter: ${pair.substring(0, eqIdx)}`;
          break;
        }
      }
    }
  }

  if (!phpSerialSource && (phpObjectRe.test(reqBody) || phpArrayRe.test(reqBody))) {
    phpSerialSource = 'request body';
  }

  if (phpSerialSource) {
    findings.push({
      title: 'DETECT: PHP Serialized Object in Request',
      detail: `PHP serialized object or array detected in ${phpSerialSource}\nTest with PHP object injection payloads targeting available classes with magic methods\nLook for __wakeup(), __destruct(), __toString() gadget chains\nTest for arbitrary object instantiation, file write, or code execution`,
      confidence: 'High',
      slug: 'PHPSerial',
    });
  }

  // --- Detection 6: .NET BinaryFormatter (AAEAAAD prefix) ---
  const dotNetBinaryPrefix = /AAEAAAD/;
  let dotNetSource = '';

  for (const { name: cookieName, value: cookieVal } of cookies) {
    if (dotNetBinaryPrefix.test(cookieVal)) {
      dotNetSource = `cookie: ${cookieName}`;
      break;
    }
  }

  if (!dotNetSource) {
    const allValues = [...query.split('&'), ...reqBody.split('&')];
    for (const pair of allValues) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1 && dotNetBinaryPrefix.test(pair.substring(eqIdx + 1))) {
        dotNetSource = `parameter: ${pair.substring(0, eqIdx)}`;
        break;
      }
    }
  }

  if (!dotNetSource && dotNetBinaryPrefix.test(reqBody)) {
    dotNetSource = 'request body';
  }

  if (dotNetSource) {
    findings.push({
      title: 'DETECT: .NET BinaryFormatter Serialized Object in Request',
      detail: `.NET BinaryFormatter base64 prefix "AAEAAAD" detected in ${dotNetSource}\nTest with ysoserial.net payloads targeting TypeConfuseDelegate, ActivitySurrogateSelectorFromFile, etc.\nCheck .NET version — BinaryFormatter is deprecated in .NET 5+ but still used in legacy apps\nTest ObjectDataProvider and WindowsIdentity gadget chains`,
      confidence: 'High',
      slug: 'DotNetBinary',
    });
  }

  // --- Detection 7: .NET serialization Content-Type ---
  if (reqContentType.includes('application/x-dotnet-serialized')) {
    findings.push({
      title: 'DETECT: .NET Serialization Content-Type in Request',
      detail: `Request Content-Type "${reqContentType}" indicates .NET serialization endpoint\nTest with ysoserial.net payloads: BinaryFormatter, SoapFormatter, NetDataContractSerializer\nCheck for gadget chains available in the application's .NET assembly set`,
      confidence: 'High',
      slug: 'DotNetSerialCT',
    });
  }

  // --- Detection 8: __VIEWSTATE with extended format analysis ---
  const viewstateParam = '__VIEWSTATE';
  let viewstateValue = '';

  for (const pair of reqBody.split('&')) {
    const eqIdx = pair.indexOf('=');
    if (eqIdx !== -1 && pair.substring(0, eqIdx) === viewstateParam) {
      viewstateValue = pair.substring(eqIdx + 1);
      break;
    }
  }

  if (viewstateValue) {
    const isEncrypted = !viewstateValue.startsWith('%2F'); // Likely encrypted/MAC-protected if no leading /
    findings.push({
      title: `DETECT: ASP.NET __VIEWSTATE Deserialization Surface (${isEncrypted ? 'MAC-protected or encrypted' : 'unprotected'})`,
      detail: `ASP.NET __VIEWSTATE parameter detected\nFormat: ${isEncrypted ? 'Appears MAC-protected or encrypted — check for weak machineKey' : 'Appears unprotected — may be injectable directly'}\nTest for machineKey disclosure via error messages, web.config exposure, or padding oracle\nUse ysoserial.net -p ViewState with known or derived machineKey\nCheck if enableViewStateMac=false or ViewStateEncryptionMode=Never is set`,
      confidence: isEncrypted ? 'Medium' : 'High',
      slug: 'ViewState',
    });
  }

  // --- Detection 9: Python pickle (gASV prefix) ---
  const picklePrefix = /gASV/;
  let pickleSource = '';

  for (const { name: cookieName, value: cookieVal } of cookies) {
    if (picklePrefix.test(cookieVal)) {
      pickleSource = `cookie: ${cookieName}`;
      break;
    }
  }

  if (!pickleSource) {
    const allValues = [...query.split('&'), ...reqBody.split('&')];
    for (const pair of allValues) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1 && picklePrefix.test(pair.substring(eqIdx + 1))) {
        pickleSource = `parameter: ${pair.substring(0, eqIdx)}`;
        break;
      }
    }
  }

  if (pickleSource) {
    findings.push({
      title: 'DETECT: Python Pickle Serialized Object in Request',
      detail: `Python pickle base64 prefix "gASV" detected in ${pickleSource}\nPickle deserialization allows arbitrary code execution via __reduce__ override\nTest with: import os; os.system("id") wrapped in pickle.dumps()\nEven sandbox environments may be escapable via pickle`,
      confidence: 'High',
      slug: 'PythonPickle',
    });
  }

  // --- Detection 10: Suspicious base64 session cookies ---
  const sessionCookieNames = ['session', 'state', 'data', 'token'];
  for (const { name: cookieName, value: cookieVal } of cookies) {
    if (sessionCookieNames.includes(cookieName.toLowerCase())) {
      // Check if value is pure base64 (no spaces, reasonable length)
      if (/^[A-Za-z0-9+/\-_]{20,}={0,2}$/.test(cookieVal)) {
        // Check if it starts with known pickle or serialization markers after decoding
        if (picklePrefix.test(cookieVal) || javaSerialPrefix.test(cookieVal) || gzipSerialPrefix.test(cookieVal)) {
          // Already caught above, skip
          break;
        }
        // Flag as potential serialized session for investigation
        findings.push({
          title: `DETECT: Base64 Session Cookie for Deserialization Investigation (${cookieName})`,
          detail: `Cookie "${cookieName}" contains a base64-like value (${cookieVal.substring(0, 40)}...)\nMay contain a serialized session object — decode and inspect format\nTest for Python pickle (gASV), Ruby Marshal (BAhJ/BAgK), or custom serialization\nModify decoded content and re-encode to test deserialization`,
          confidence: 'Low',
          slug: `SessionCookie${cookieName}`,
        });
        break;
      }
    }
  }

  // --- Detection 11: Ruby Marshal (BAh / BAgK prefix) ---
  const rubyMarshalPrefixes = [/BAgK/, /BAh[A-Za-z]/];
  let rubySource = '';

  for (const { name: cookieName, value: cookieVal } of cookies) {
    if (rubyMarshalPrefixes.some((re) => re.test(cookieVal))) {
      rubySource = `cookie: ${cookieName}`;
      break;
    }
  }

  if (!rubySource) {
    const allValues = [...query.split('&'), ...reqBody.split('&')];
    for (const pair of allValues) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx !== -1) {
        const val = pair.substring(eqIdx + 1);
        if (rubyMarshalPrefixes.some((re) => re.test(val))) {
          rubySource = `parameter: ${pair.substring(0, eqIdx)}`;
          break;
        }
      }
    }
  }

  if (rubySource) {
    findings.push({
      title: 'DETECT: Ruby Marshal Serialized Object in Request',
      detail: `Ruby Marshal serialized object prefix detected in ${rubySource}\nRuby Marshal.load is equivalent to eval — allows RCE via gadget chains\nTest with universal Ruby deserialization payload targeting Gem::Requirement\nCheck if Rails or Rack session uses Marshal without HMAC verification`,
      confidence: 'High',
      slug: 'RubyMarshal',
    });
  }

  // --- Detection 12: Node.js node-serialize / funcster patterns ---
  const nodeSerializeRe = /_\$ND_FUNC\$_/;
  const funcsterRe = /__js_function/;

  if (nodeSerializeRe.test(reqBody) || funcsterRe.test(reqBody)) {
    const libName = nodeSerializeRe.test(reqBody) ? 'node-serialize (_$ND_FUNC$_)' : 'funcster (__js_function)';
    findings.push({
      title: `DETECT: Node.js Unsafe Deserialization Pattern (${libName})`,
      detail: `Request body contains Node.js deserialization marker: ${libName}\nThis allows IIFE (immediately invoked function expression) injection for RCE\nTest payload: {"rce":"_$ND_FUNC$_function(){ require('child_process').exec('id') }()"}\nCheck if node-serialize, funcster, or serialize-javascript is used unsafely`,
      confidence: 'High',
      slug: 'NodeSerialize',
    });
  }

  // --- Detection 13: Deserialization error strings in response ---
  const deserialErrors = [
    { re: /ClassNotFoundException/i, name: 'ClassNotFoundException (Java)' },
    { re: /java\.io\.InvalidClassException/i, name: 'java.io.InvalidClassException' },
    { re: /java\.io\.StreamCorruptedException/i, name: 'java.io.StreamCorruptedException' },
    { re: /unserialize\(\):\s*Error at offset/i, name: 'PHP unserialize() error' },
    { re: /UnpicklingError/i, name: 'Python UnpicklingError' },
    { re: /_pickle\.UnpicklingError/i, name: 'Python _pickle.UnpicklingError' },
    { re: /SerializationException/i, name: '.NET SerializationException' },
    { re: /com\.thoughtworks\.xstream/i, name: 'XStream (Java XML deserialization)' },
    { re: /org\.yaml\.snakeyaml/i, name: 'SnakeYAML (Java YAML deserialization)' },
    { re: /Cannot deserialize/i, name: 'Cannot deserialize (Jackson)' },
    { re: /MismatchedInputException/i, name: 'MismatchedInputException (Jackson)' },
    { re: /Marshal\.load/i, name: 'Ruby Marshal.load exposed' },
    { re: /Marshal::TypeError/i, name: 'Ruby Marshal::TypeError' },
  ];

  for (const { re, name } of deserialErrors) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: Deserialization Error in Response (${name})`,
        detail: `Response contains deserialization error: ${name}\nThis confirms a deserialization operation is occurring and errors reach the client\nIdentify the serialization format and test with format-appropriate payloads\nCheck if the error leaks class names or stack traces for gadget chain discovery`,
        confidence: 'High',
        slug: 'DeserialError',
      });
      break;
    }
  }

  // --- Detection 14: Response Content-Type indicating serialized object ---
  if (
    respContentType.includes('application/x-java-serialized-object') ||
    respContentType.includes('application/x-java-object')
  ) {
    findings.push({
      title: 'DETECT: Java Serialized Object in Response Content-Type',
      detail: `Response Content-Type "${respContentType}" indicates server is returning a Java serialized object\nBidirectional serialization endpoints may deserialize request bodies of the same type\nTest by sending modified serialized objects in request body with same Content-Type\nUse ysoserial to craft payloads for available gadget chains`,
      confidence: 'High',
      slug: 'JavaSerialRespCT',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-deserialization-surface:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nStatus: ${code}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/insecure-deserialization/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
