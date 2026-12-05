# SSTI Indicator

**ID:** `hunt-ssti-indicator`
**Category:** Injection
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Uses a two-pronged approach to identify server-side template injection (SSTI) attack surface.

**Prong A — Response error patterns:** Scans response bodies for template engine exception messages that confirm user input is being evaluated by a template engine. Covers 16 engine families: Jinja2/Python (`jinja2.exceptions`, `UndefinedError`, `TemplateSyntaxError`, Werkzeug), Twig/PHP (`Twig_Error_Syntax`, `Twig\Error\SyntaxError`, `Twig\Error\RuntimeError`), FreeMarker/Java (`freemarker.core.ParseException`, `FTL stack trace`), ERB/Ruby (`ActionView::Template::Error`, `SyntaxError.*erb`), EJS/Node.js (`EJSError`), Handlebars/Node.js (`Handlebars: Access has been denied`), Smarty/PHP (`Smarty error:`, `SmartyCompilerException`), Thymeleaf/Java (`org.thymeleaf`, `TemplateProcessingException`), Mako/Python (`mako.exceptions`, `MakoException`), Nunjucks/Node.js (`Template render error` + `nunjucks`), Apache Velocity (`org.apache.velocity`, `VelocityException`), OGNL/Struts (`ognl.OgnlException`, `ValueStack`), Java EL (`javax.el.ELException`, `ELParseException`), Spring SpEL (`SpelParseException`, `SpelEvaluationException`), Pug/Jade (`PugException`), and Go templates (`template: <name>:<line>:`).

**Prong B — Request template syntax:** Scans URL query strings and request bodies for template expression syntax patterns: `{{...}}` (Jinja2/Twig/Handlebars), `${...}` (EL/SpEL/FreeMarker/EJS), `<#...>` (FreeMarker directives), `<%=...%>` (ERB/EJS/JSP), `#{...}` (Ruby/Pug), `%{...}` (Velocity/OGNL). Only raises input-based findings when the response status indicates the input was processed (4xx errors, redirects, or other indicators that it wasn't simply reflected verbatim).

References `skills/server-side-template-injection/`.

## Detection criteria

**Prong A (error-based — High confidence):**
- Jinja2: `jinja2.exceptions.`, `UndefinedError:`, `TemplateSyntaxError:`, `werkzeug.exceptions.`
- Twig: `Twig_Error_Syntax`, `Twig\Error\SyntaxError`, `Twig\Error\RuntimeError`
- FreeMarker: `freemarker.core.ParseException`, `freemarker.core.InvalidReferenceException`, `FTL stack trace`
- ERB: `SyntaxError.*\.erb`, `ActionView::Template::Error`, `ActionView::SyntaxErrorInTemplate`
- EJS: `EJSError:`, `ejs.TemplateError`
- Handlebars: `Handlebars: Access has been denied`, `handlebars.RuntimeError`
- Smarty: `Smarty error:`, `SmartyCompilerException`
- Thymeleaf: `org.thymeleaf.`, `TemplateProcessingException`
- Mako: `mako.exceptions.`, `MakoException`
- Nunjucks: `Template render error` + `nunjucks` in same response
- Velocity: `org.apache.velocity.`, `VelocityException`
- OGNL/Struts: `ognl.OgnlException`, `ValueStack`, `com.opensymphony.xwork2.`
- Java EL: `javax.el.ELException`, `ELParseException`, `jakarta.el.ELException`
- Spring SpEL: `org.springframework.expression.`, `SpelParseException`, `SpelEvaluationException`
- Pug/Jade: `PugException`, `jade.*unexpected token`, `pug.*unexpected token`
- Go templates: `template: <name>:<line>:`, `execute template`, `html/template.*error`

**Prong B (input-based — Medium/Low confidence):**
- `{{...}}`, `${...}`, `<#...>`, `<%=...%>`, `#{...}`, `%{...}` in query params or request body
- Only raised when response status is 4xx, 3xx, or response does not reflect the same syntax back

## Signal output

- **Title:** `DETECT: SSTI Error — <Engine>` (error-based) or `DETECT: SSTI — Template Syntax in Request (<pattern>)` (input-based)
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-ssti-indicator:<host>:<path>:<engine-slug>` — separate finding per engine family and per detection prong

## False positive rate

**Prong A: Very low** — template engine exception class names and stack trace strings are highly specific. The Go templates pattern (`template: <name>:<line>:`) is Medium confidence as it could theoretically match unrelated text.

**Prong B: Low–Medium** — template syntax in requests is a meaningful signal only when the server appears to have processed it. The guard condition (4xx/redirect/non-reflection) reduces noise from applications that safely reflect user input back in error messages.

## Next steps

- **Jinja2:** Test `{{7*7}}` → 49 confirms evaluation; then `{{config}}` for secret key leak; then `{{self.__class__.__mro__[1].__subclasses__()}}` for class enumeration leading to RCE
- **Twig:** Test `{{7*7}}` → 49; then `{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}` for RCE
- **FreeMarker:** Test `${7*7}`; then `<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}` for RCE
- **ERB:** Test `<%=7*7%>`; then `<%=\`id\`%>` for command execution
- **Smarty:** Test `{7*7}`; then `{Smarty.version}` for info; `{system("id")}` (v3)
- **Thymeleaf:** Test `__${7*7}__`; Spring expression context may allow `T(java.lang.Runtime).getRuntime().exec("id")`
- **OGNL/Struts:** Test `%{7*7}`; CVE-2017-5638 style payloads for confirmed Struts 2 installations
- **Velocity:** Test `#set($x=7*7)$x`; then `#set($e="")$e.class.forName("java.lang.Runtime")...`

## Community workflow overlap

None — no community Caido workflows cover SSTI detection.
