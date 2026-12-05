/**
 * OpenHunt Detection: Command Injection Indicators
 * ID: hunt-command-injection-indicators
 * Category: Injection
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/command-injection/
 * Community overlap: OWASP Top 25 community workflow flags some cmd-parameter names by name only;
 *   we complement with (a) response error pattern analysis and (b) parameter-value analysis for
 *   path/operator characters — not just parameter name matching.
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
  const query = request.getQuery() ?? '';
  const reqHeaders = lowerHeaders(request.getHeaders());
  const reqContentType = (reqHeaders['content-type']?.[0] ?? '').toLowerCase();
  const reqBody = request.getBody()?.toText() ?? '';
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
    respContentType.includes('font/')
  ) return;

  const findings = [];

  // --- Detection A: Response body shell error patterns ---
  const shellErrorPatterns = [
    { re: /\/bin\/(?:sh|bash|dash|zsh|ksh)\s*:\s*\S+\s*:\s*(?:command not found|not found|No such file|Permission denied)/i, name: 'Unix shell error (/bin/sh or /bin/bash)' },
    { re: /\bcommand not found\b/i, name: 'command not found' },
    { re: /sh:\s*\d+:\s*\S+:\s*(?:not found|Permission denied|Syntax error)/i, name: 'sh: N: error' },
    { re: /sh:\s*line\s*\d+:\s*/i, name: 'sh: line N: error' },
    { re: /'[^']{0,100}'\s+is not recognized as an internal or external command/i, name: 'Windows cmd not recognized' },
    { re: /The system cannot find the path specified/i, name: 'Windows path not found' },
    { re: /is not recognized as the name of a cmdlet, function, script file, or operable program/i, name: 'PowerShell cmdlet not found' },
    { re: /SyntaxError:\s*EOL while scanning string literal/i, name: 'Python EOL string literal (code injection)' },
    { re: /NameError:\s*name\s+'[^']+'\s+is not defined/i, name: 'Python NameError (code injection)' },
  ];

  for (const { re, name } of shellErrorPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: Command Injection Error in Response (${name})`,
        detail: `Response contains shell/interpreter error: ${name}\nStatus: ${code}\nThis confirms user input is reaching command execution context\nTest for blind injection via time delays (sleep 5) or out-of-band (curl/ping to collaborator)`,
        confidence: 'High',
        slug: 'CmdInjErrorResp',
      });
      break; // One error-pattern finding per response
    }
  }

  // --- Detection B: Request parameters with command-like names AND suspicious values ---
  // Parameter names that commonly appear in command injection surfaces
  const cmdParamNames = /[?&](cmd|exec|command|execute|ping|query|jump|code|reg|do|func|arg|option|load|process|step|read|feature|exe|module|payload|run|print|shell|daemon|upload|dir|action|log|ip|cli|host|hostname|target|address|server|domain|url|file|path|filename)=/i;

  // Value patterns suggesting OS command/path content
  const suspiciousValue = /[\/|;&]|&&|\|\||`|\$\(|%0[aAdD]|%7[cC]|%26|%3[bB]|^\/[a-zA-Z]/;

  const fullInput = (query ? '?' + query : '') + ' ' + reqBody;

  if (cmdParamNames.test(fullInput)) {
    const paramMatch = fullInput.match(cmdParamNames);
    const paramName = paramMatch ? paramMatch[1] : 'unknown';

    // Extract the parameter value
    const valueRe = new RegExp(`[?&]${paramName}=([^&\\s]+)`, 'i');
    const valueMatch = valueRe.exec(fullInput);
    let paramValue = '';
    if (valueMatch) {
      try {
        paramValue = decodeURIComponent(valueMatch[1]);
      } catch (_) {
        paramValue = valueMatch[1];
      }
      // Double-decode to catch double-encoded payloads (e.g. %257c → %7c → |)
      try {
        paramValue = decodeURIComponent(paramValue);
      } catch (_) {}
    }

    if (paramValue && suspiciousValue.test(paramValue)) {
      findings.push({
        title: 'DETECT: Command-Injection-Prone Parameter with Suspicious Value',
        detail: `Parameter "${paramName}" has a value containing shell operator or path characters\nValue (truncated): ${paramValue.substring(0, 80)}\nStatus: ${code}\nTest with: ${paramName}=;sleep+5, ${paramName}=||id, ${paramName}=$(id)`,
        confidence: 'Medium',
        slug: 'CmdInjParamValue',
      });
    } else if (paramValue) {
      // Flag the parameter name surface even without obviously suspicious value
      findings.push({
        title: 'DETECT: Command-Injection-Prone Parameter Name',
        detail: `Parameter "${paramName}" is a high-risk name for OS command injection\nValue: ${paramValue.substring(0, 80)}\nStatus: ${code}\nTest with command separators: ;id, |id, &&id, \`id\`, $(id)`,
        confidence: 'Low',
        slug: 'CmdInjParamName',
      });
    }
  }

  // --- Detection C: Blind timing/OOB probe responses ---
  // Unusually slow responses to cmd-param endpoints may indicate blind injection
  // (Caido doesn't expose roundtrip time in passive workflows by default, skip)

  // --- Detection D: Windows command output patterns in response ---
  const winOutputPatterns = [
    { re: /Volume in drive [A-Z] (?:is|has no label)/i, name: 'Windows dir listing output' },
    { re: /Directory of [A-Z]:\\/i, name: 'Windows dir command output' },
    { re: /\d+ File\(s\)\s+[\d,]+ bytes/i, name: 'Windows dir summary' },
    { re: /Microsoft Windows \[Version \d+\.\d+\.\d+\]/i, name: 'Windows ver command output' },
    { re: /uid=\d+\([\w-]+\)\s+gid=\d+\([\w-]+\)/i, name: 'Unix id command output' },
    { re: /total \d+\ndrwx/m, name: 'Unix ls -la output' },
  ];

  for (const { re, name } of winOutputPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: `DETECT: Command Output in Response (${name})`,
        detail: `Response contains output consistent with OS command execution: ${name}\nThis is a HIGH confidence indicator of successful command injection`,
        confidence: 'High',
        slug: 'CmdOutputResp',
      });
      break;
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const dedupeKey = `detect:hunt-command-injection:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/command-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
