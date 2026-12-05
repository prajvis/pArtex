/**
 * OpenHunt Detection: Debug / Development Mode Indicator
 * ID: hunt-debug-mode-indicator
 * Category: Miscellaneous High-Value
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/reverse-proxy-misconfiguration/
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

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const findings = [];

  // --- Detection 1: Symfony debug profiler ---
  const debugToken = respHeaders['x-debug-token']?.[0];
  const debugTokenLink = respHeaders['x-debug-token-link']?.[0];
  if (debugToken || debugTokenLink) {
    findings.push({
      title: 'DETECT: Symfony Debug Profiler Exposed',
      detail: `X-Debug-Token: ${debugToken ?? 'absent'}\nX-Debug-Token-Link: ${debugTokenLink ?? 'absent'}\nSymfony profiler exposes: SQL queries, session data, request parameters, environment variables, server configuration\nAccess: ${debugTokenLink || `/_profiler/${debugToken}`}`,
      confidence: 'High',
    });
  }

  // --- Detection 2: PHP debug bar ---
  if (respBody.includes('phpdebugbar') || respBody.includes('PhpDebugBar')) {
    findings.push({
      title: 'DETECT: PHP Debug Bar Enabled',
      detail: `PHP Debug Bar detected in response body\nExposes: database queries, request data, session info, timeline, exceptions\nOften includes raw SQL queries with parameter values`,
      confidence: 'High',
    });
  }

  // --- Detection 3: Django DEBUG mode ---
  if (respBody.includes('You\'re seeing this error because you have <code>DEBUG = True</code>')
      || respBody.includes('Django tried these URL patterns')
      || (respBody.includes('settings.DEBUG') && respBody.includes('Django'))) {
    findings.push({
      title: 'DETECT: Django DEBUG Mode Enabled',
      detail: `Django debug page detected\nDEBUG=True exposes: full stack traces, settings module path, installed apps, middleware, URL patterns, SQL queries, template context\nOften includes database credentials in settings`,
      confidence: 'High',
    });
  }

  // --- Detection 4: Spring Boot Actuator endpoints ---
  const actuatorPaths = ['/actuator', '/actuator/health', '/actuator/env', '/actuator/mappings',
    '/actuator/beans', '/actuator/configprops', '/actuator/heapdump', '/actuator/threaddump',
    '/actuator/info', '/actuator/metrics', '/actuator/loggers', '/actuator/httptrace'];
  if (actuatorPaths.some(p => path === p || path.startsWith(p + '/') || path.startsWith(p + '?'))) {
    if (code === 200) {
      findings.push({
        title: 'DETECT: Spring Boot Actuator Endpoint',
        detail: `Actuator endpoint accessible: ${path}\nHigh-value endpoints: /actuator/env (environment variables, credentials), /actuator/heapdump (memory dump with secrets), /actuator/configprops (configuration with passwords)\nTest all actuator sub-endpoints for sensitive data`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 5: Werkzeug/Python interactive debugger ---
  if (respBody.includes('__debugger__') || respBody.includes('Werkzeug Debugger')
      || respBody.includes('traceback_str') || respBody.includes('werkzeug.debug')) {
    findings.push({
      title: 'DETECT: Werkzeug Interactive Debugger',
      detail: `Werkzeug debugger detected — provides interactive Python console in the browser\nIf PIN is not set or is guessable, this allows arbitrary code execution\nPIN can sometimes be computed from server metadata (MAC address, machine ID, Python version)`,
      confidence: 'High',
    });
  }

  // --- Detection 6: Node.js debug indicators ---
  const xPoweredBy = (respHeaders['x-powered-by']?.[0] ?? '').toLowerCase();
  if (xPoweredBy.includes('express') && respBody.includes('<pre>') && code >= 400) {
    // Express default error handler with stack traces
    if (/at\s+\w+\s+\(/.test(respBody) || /at\s+Object\./.test(respBody)) {
      findings.push({
        title: 'DETECT: Express.js Debug Error Handler',
        detail: `Express default error handler with stack trace\nX-Powered-By: ${xPoweredBy}\nStack traces reveal: file paths, module versions, internal function names`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 7: ASP.NET custom errors off ---
  if (respBody.includes('customErrors mode="Off"') || respBody.includes('customErrors mode=&quot;Off&quot;')) {
    findings.push({
      title: 'DETECT: ASP.NET Custom Errors Disabled',
      detail: `customErrors mode="Off" detected — full error details shown to users\nExposes: stack traces, file paths, connection strings, internal exceptions`,
      confidence: 'High',
    });
  }

  // --- Detection 8: Debug headers from various frameworks ---
  const debugHeaders = [
    ['x-aspnet-version', 'ASP.NET Version'],
    ['x-aspnetmvc-version', 'ASP.NET MVC Version'],
    ['x-sourcefiles', 'ASP.NET Source Files (IIS debug)'],
    ['x-runtime', 'Ruby/Rails Runtime'],
  ];
  for (const [header, name] of debugHeaders) {
    const val = respHeaders[header]?.[0];
    if (val) {
      findings.push({
        title: `DETECT: Debug Header Exposed (${name})`,
        detail: `${header}: ${val}\nFramework version headers enable targeted CVE exploitation\nThese headers should be stripped in production`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 9: Laravel debug mode ---
  if (respBody.includes('Whoops!') && respBody.includes('filePath') && respBody.includes('Illuminate\\')) {
    findings.push({
      title: 'DETECT: Laravel Debug Mode (Ignition)',
      detail: `Laravel Ignition error page detected\nExposes: full stack trace, file contents, environment variables, database connection details\nIgnition has known RCE vulnerabilities (CVE-2021-3129)`,
      confidence: 'High',
    });
  }

  // --- Detection 10: phpinfo() page ---
  if (/phpinfo\(\)|PHP Version \d+\.\d+/i.test(respBody) && /<table/i.test(respBody)) {
    findings.push({
      title: 'DETECT: phpinfo() Page Exposed',
      detail: `phpinfo() output detected at ${path}\nExposes: PHP version, loaded modules, environment variables, server paths, database credentials in environment\nCritical information disclosure — disable in production`,
      confidence: 'High',
    });
  }

  // --- Detection 11: PHP version in headers ---
  if (xPoweredBy.match(/php\/\d/i)) {
    const phpVersion = xPoweredBy.match(/php\/([\d.]+)/i)?.[1] ?? 'unknown';
    findings.push({
      title: 'DETECT: PHP Version Exposed',
      detail: `X-Powered-By: ${respHeaders['x-powered-by']?.[0]}\nPHP version ${phpVersion} disclosed — enables targeted CVE exploitation\nStrip with expose_php = Off in php.ini`,
      confidence: 'Low',
    });
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-debug-mode:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Access debug interfaces for sensitive data extraction. Check for RCE via interactive consoles. Strip debug headers in production.\nSkill: ~/.claude/skills/reverse-proxy-misconfiguration/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
