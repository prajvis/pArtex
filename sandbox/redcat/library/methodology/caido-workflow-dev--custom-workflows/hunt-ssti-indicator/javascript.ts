/**
 * OpenHunt Detection: SSTI Indicator
 * ID: hunt-ssti-indicator
 * Category: Injection
 * Colour: #ef4444
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/server-side-template-injection/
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
  const method = request.getMethod();
  const query = request.getQuery() ?? '';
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
    respContentType.includes('font/') ||
    respContentType.includes('application/pdf') ||
    respContentType.includes('application/zip') ||
    respContentType.includes('application/octet-stream')
  ) return;

  const findings = [];

  // =========================================================================
  // PRONG A: Response body template engine error patterns
  // =========================================================================

  // --- Detection A1: Jinja2 / Python errors ---
  const jinja2Patterns = [
    { re: /jinja2\.exceptions\./i, name: 'Jinja2 jinja2.exceptions' },
    { re: /UndefinedError:/i, name: 'Jinja2 UndefinedError' },
    { re: /TemplateSyntaxError:/i, name: 'Jinja2/Twig TemplateSyntaxError' },
    { re: /werkzeug\.exceptions\./i, name: 'Werkzeug exception (Jinja2/Flask)' },
    { re: /jinja2\.TemplateNotFound/i, name: 'Jinja2 TemplateNotFound' },
  ];

  for (const { re, name } of jinja2Patterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Jinja2/Python',
        detail: `Response contains Jinja2/Python template engine error: ${name}\nTemplate engine is processing user input\nTest with: {{7*7}} → 49, {{config}}, {{self.__class__.__mro__[1].__subclasses__()}}`,
        confidence: 'High',
        engine: 'Jinja2',
        slug: 'jinja2',
      });
      break;
    }
  }

  // --- Detection A2: Twig (PHP) errors ---
  const twigPatterns = [
    { re: /Twig_Error_Syntax/i, name: 'Twig_Error_Syntax (Twig 1.x)' },
    { re: /Twig\\Error\\SyntaxError/i, name: 'Twig\\Error\\SyntaxError (Twig 2/3)' },
    { re: /Twig\\Error\\RuntimeError/i, name: 'Twig\\Error\\RuntimeError' },
    { re: /Twig_Error_Runtime/i, name: 'Twig_Error_Runtime (Twig 1.x)' },
    { re: /\btwig\b.*\bsyntax\b/i, name: 'Twig syntax error (generic)' },
  ];

  for (const { re, name } of twigPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Twig (PHP)',
        detail: `Response contains Twig template engine error: ${name}\nTest with: {{7*7}} → 49, {{_self.env.registerUndefinedFilterCallback("exec")}}, {{["id"]|filter("system")}}`,
        confidence: 'High',
        engine: 'Twig',
        slug: 'twig',
      });
      break;
    }
  }

  // --- Detection A3: FreeMarker (Java) errors ---
  const freemarkerPatterns = [
    { re: /freemarker\.core\.ParseException/i, name: 'FreeMarker ParseException' },
    { re: /freemarker\.core\.InvalidReferenceException/i, name: 'FreeMarker InvalidReferenceException' },
    { re: /FTL stack trace/i, name: 'FreeMarker FTL stack trace' },
    { re: /freemarker\.template\./i, name: 'FreeMarker freemarker.template exception' },
  ];

  for (const { re, name } of freemarkerPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — FreeMarker (Java)',
        detail: 'Response contains FreeMarker template engine error: ' + name + '\nTest with: ${7*7} → 49, <#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}',
        confidence: 'High',
        engine: 'FreeMarker',
        slug: 'freemarker',
      });
      break;
    }
  }

  // --- Detection A4: ERB / Ruby on Rails errors ---
  const erbPatterns = [
    { re: /SyntaxError.*\.erb/i, name: 'Ruby ERB SyntaxError' },
    { re: /ActionView::Template::Error/i, name: 'Rails ActionView::Template::Error' },
    { re: /NoMethodError.*erb/i, name: 'Ruby ERB NoMethodError' },
    { re: /ActionView::SyntaxErrorInTemplate/i, name: 'Rails SyntaxErrorInTemplate' },
  ];

  for (const { re, name } of erbPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — ERB/Ruby',
        detail: `Response contains ERB/Ruby template engine error: ${name}\nTest with: <%=7*7%> → 49, <%=\`id\`%> for RCE`,
        confidence: 'High',
        engine: 'ERB',
        slug: 'erb',
      });
      break;
    }
  }

  // --- Detection A5: EJS (Node.js) errors ---
  const ejsPatterns = [
    { re: /EJSError:/i, name: 'EJS EJSError' },
    { re: /ejs\.TemplateError/i, name: 'EJS TemplateError' },
    { re: /Could not find (matching|closing) tag for/i, name: 'EJS tag mismatch' },
  ];

  for (const { re, name } of ejsPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — EJS (Node.js)',
        detail: `Response contains EJS template engine error: ${name}\nTest with: <%=7*7%> → 49, <%- global.process.mainModule.require('child_process').execSync('id') %>`,
        confidence: 'High',
        engine: 'EJS',
        slug: 'ejs',
      });
      break;
    }
  }

  // --- Detection A6: Handlebars (Node.js) errors ---
  const handlebarsPatterns = [
    { re: /Handlebars: Access has been denied/i, name: 'Handlebars prototype access denial' },
    { re: /handlebars\.RuntimeError/i, name: 'Handlebars RuntimeError' },
    { re: /handlebars\.Exception/i, name: 'Handlebars Exception' },
    { re: /You don't have permission to access "[^"]*" on this server/i, name: 'Handlebars sandboxed property access' },
  ];

  for (const { re, name } of handlebarsPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Handlebars (Node.js)',
        detail: `Response contains Handlebars template engine error: ${name}\nTest with: {{7*7}} → 49 (if sandbox bypass works), {{#with "s" as |string|}}\n{{#with "e"}}\n{{#with split as |conslist|}}\n{{this.pop}}\n{{this.push (lookup string.sub "constructor")}}\n{{/with}}\n{{/with}}\n{{/with}}`,
        confidence: 'High',
        engine: 'Handlebars',
        slug: 'handlebars',
      });
      break;
    }
  }

  // --- Detection A7: Smarty (PHP) errors ---
  const smartyPatterns = [
    { re: /Smarty error:/i, name: 'Smarty error' },
    { re: /SmartyCompilerException/i, name: 'SmartyCompilerException' },
    { re: /Smarty_Compiler\./i, name: 'Smarty_Compiler exception' },
  ];

  for (const { re, name } of smartyPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Smarty (PHP)',
        detail: `Response contains Smarty template engine error: ${name}\nTest with: {7*7} → 49, {php}echo shell_exec("id");{/php} (deprecated but sometimes works)`,
        confidence: 'High',
        engine: 'Smarty',
        slug: 'smarty',
      });
      break;
    }
  }

  // --- Detection A8: Thymeleaf (Java/Spring) errors ---
  const thymeleafPatterns = [
    { re: /org\.thymeleaf\./i, name: 'Thymeleaf org.thymeleaf exception' },
    { re: /TemplateProcessingException/i, name: 'Thymeleaf TemplateProcessingException' },
    { re: /org\.thymeleaf\.exceptions\./i, name: 'Thymeleaf exception class' },
  ];

  for (const { re, name } of thymeleafPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Thymeleaf (Java/Spring)',
        detail: `Response contains Thymeleaf template engine error: ${name}\nTest with: __${'{T(java.lang.Runtime).getRuntime().exec("id")}'}__ (Spring expression), ${'{7*7}'}`,
        confidence: 'High',
        engine: 'Thymeleaf',
        slug: 'thymeleaf',
      });
      break;
    }
  }

  // --- Detection A9: Mako (Python) errors ---
  const makoPatterns = [
    { re: /mako\.exceptions\./i, name: 'Mako mako.exceptions' },
    { re: /MakoException/i, name: 'Mako MakoException' },
    { re: /mako\.template\./i, name: 'Mako mako.template exception' },
  ];

  for (const { re, name } of makoPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Mako (Python)',
        detail: 'Response contains Mako template engine error: ' + name + '\nTest with: ${7*7} → 49, <%\nimport os\nx=os.popen(\'id\').read()\n%>${x}',
        confidence: 'High',
        engine: 'Mako',
        slug: 'mako',
      });
      break;
    }
  }

  // --- Detection A10: Nunjucks (Node.js) errors ---
  if (/Template render error/i.test(respBody) && /nunjucks/i.test(respBody)) {
    findings.push({
      title: 'DETECT: SSTI Error — Nunjucks (Node.js)',
      detail: 'Response contains Nunjucks template render error\nTest with: {{7*7}} → 49, {{range.constructor("return global.process.mainModule.require(\'child_process\').execSync(\'id\')")()}}',
      confidence: 'High',
      engine: 'Nunjucks',
      slug: 'nunjucks',
    });
  }

  // --- Detection A11: Apache Velocity (Java) errors ---
  const velocityPatterns = [
    { re: /org\.apache\.velocity\./i, name: 'Velocity org.apache.velocity exception' },
    { re: /VelocityException/i, name: 'Velocity VelocityException' },
    { re: /ParseErrorException.*velocity/i, name: 'Velocity ParseErrorException' },
  ];

  for (const { re, name } of velocityPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Apache Velocity (Java)',
        detail: `Response contains Velocity template engine error: ${name}\nTest with: #set($x 7*7)$x → 49, #set($e="e")$e.getClass().forName("java.lang.Runtime").getMethod("exec","".class).invoke($e.getClass().forName("java.lang.Runtime").getMethod("getRuntime").invoke(null),"id")`,
        confidence: 'High',
        engine: 'Velocity',
        slug: 'velocity',
      });
      break;
    }
  }

  // --- Detection A12: OGNL / Struts errors ---
  const ognlPatterns = [
    { re: /ognl\.OgnlException/i, name: 'OGNL OgnlException (Struts)' },
    { re: /ValueStack/i, name: 'Struts ValueStack reference' },
    { re: /com\.opensymphony\.xwork2\./i, name: 'Struts xwork2 exception' },
  ];

  for (const { re, name } of ognlPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — OGNL/Struts',
        detail: `Response contains OGNL/Struts expression error: ${name}\nTest with: %{7*7} → 49, %{@java.lang.Runtime@getRuntime().exec("id")} (CVE-2017-5638 style)`,
        confidence: 'High',
        engine: 'OGNL',
        slug: 'ognl',
      });
      break;
    }
  }

  // --- Detection A13: Java EL errors ---
  const elPatterns = [
    { re: /javax\.el\.ELException/i, name: 'Java EL ELException' },
    { re: /ELParseException/i, name: 'Java EL ELParseException' },
    { re: /jakarta\.el\.ELException/i, name: 'Jakarta EL ELException' },
  ];

  for (const { re, name } of elPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Java EL',
        detail: 'Response contains Java Expression Language error: ' + name + '\nTest with: ${7*7} → 49, ${"".class.forName("java.lang.Runtime")}',
        confidence: 'High',
        engine: 'Java EL',
        slug: 'javaeel',
      });
      break;
    }
  }

  // --- Detection A14: Spring SpEL errors ---
  const spelPatterns = [
    { re: /org\.springframework\.expression\./i, name: 'Spring SpEL org.springframework.expression' },
    { re: /SpelParseException/i, name: 'Spring SpelParseException' },
    { re: /SpelEvaluationException/i, name: 'Spring SpelEvaluationException' },
  ];

  for (const { re, name } of spelPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Spring SpEL',
        detail: 'Response contains Spring SpEL error: ' + name + '\nTest with: ${7*7} → 49, ${T(java.lang.Runtime).getRuntime().exec("id")}',
        confidence: 'High',
        engine: 'SpEL',
        slug: 'spel',
      });
      break;
    }
  }

  // --- Detection A15: Pug/Jade (Node.js) errors ---
  const pugPatterns = [
    { re: /PugException/i, name: 'Pug PugException' },
    { re: /jade.*unexpected token/i, name: 'Jade unexpected token' },
    { re: /pug.*unexpected token/i, name: 'Pug unexpected token' },
  ];

  for (const { re, name } of pugPatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Pug/Jade (Node.js)',
        detail: `Response contains Pug/Jade template engine error: ${name}\nTest with: #{7*7} → 49`,
        confidence: 'High',
        engine: 'Pug',
        slug: 'pug',
      });
      break;
    }
  }

  // --- Detection A16: Go template errors ---
  const goTemplatePatterns = [
    { re: /template:\s+[\w\-]+:\d+:/i, name: 'Go template: parse error' },
    { re: /execute template/i, name: 'Go template execute error' },
    { re: /html\/template.*error/i, name: 'Go html/template error' },
  ];

  for (const { re, name } of goTemplatePatterns) {
    if (re.test(respBody)) {
      findings.push({
        title: 'DETECT: SSTI Error — Go Templates',
        detail: `Response contains Go template engine error: ${name}\nTest with: {{7*7}} → 49, {{.}} to dump context`,
        confidence: 'Medium',
        engine: 'Go',
        slug: 'go',
      });
      break;
    }
  }

  // =========================================================================
  // PRONG B: Template syntax in request parameters
  // =========================================================================

  // URL-decode form body and query so template syntax like {{7*7}} is recognised
  let decodedBody = reqBody;
  try {
    if (/%[0-9a-fA-F]{2}/.test(reqBody)) {
      decodedBody = decodeURIComponent(reqBody.replace(/\+/g, ' '));
    }
  } catch (_) { /* keep raw */ }
  let decodedQuery = query;
  try {
    if (/%[0-9a-fA-F]{2}/.test(query)) {
      decodedQuery = decodeURIComponent(query.replace(/\+/g, ' '));
    }
  } catch (_) { /* keep raw */ }
  const fullInput = decodedQuery + ' ' + decodedBody;

  const templateSyntaxPatterns = [
    { re: /\{\{.{1,100}\}\}/, name: '{{...}} Jinja2/Twig/Handlebars/Nunjucks syntax' },
    { re: /\$\{.{1,100}\}/, name: '${...} EL/SpEL/FreeMarker/EJS syntax' },
    { re: /<#.{1,100}>/, name: '<#...> FreeMarker directive syntax' },
    { re: /<%=.{1,100}%>/, name: '<%=...%> ERB/EJS/JSP syntax' },
    { re: /#\{.{1,100}\}/, name: '#{...} Ruby/Pug interpolation syntax' },
    { re: /%\{.{1,100}\}/, name: '%{...} Velocity/OGNL expression syntax' },
    { re: /<%\s*import\s+os\s*%>/, name: '<%...%> Mako Python block with os import' },
  ];

  for (const { re, name } of templateSyntaxPatterns) {
    if (re.test(fullInput)) {
      // Only flag if response suggests the input was processed (not a static 200 pass-through)
      // Meaningful signals: error responses, redirects, or response with template-looking content
      const inputProcessed = code >= 400 || code === 302 || code === 301 ||
        /\{\{|\$\{|<%|<#/.test(respBody) === false;

      if (inputProcessed) {
        findings.push({
          title: `DETECT: SSTI — Template Syntax in Request (${name})`,
          detail: `Request contains template syntax pattern: ${name}\nHTTP Status: ${code}\nIf the application renders user input through a template engine, this may trigger evaluation\nTest: send {{7*7}} and check if response contains 49`,
          confidence: code >= 400 ? 'Medium' : 'Low',
          engine: 'Unknown (request pattern)',
          slug: 'reqsyntax',
        });
        break;
      }
    }
  }

  // =========================================================================
  // Create findings (separate dedup keys for error-based vs input-based)
  // =========================================================================

  for (const f of findings) {
    const dedupeKey = `detect:hunt-ssti-indicator:${host}:${path}:${f.slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${method}\nHTTP Status: ${code}\nEngine: ${f.engine}\nConfidence: ${f.confidence}\n${f.detail}\nSkill: ~/.claude/skills/server-side-template-injection/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
