# Taint Propagation Patterns

How user-controlled data flows from sources to sinks through JavaScript code. Understanding propagation is core skill in taint analysis — source and sink in same file mean nothing unless data flows between them.

---

## Operations That Preserve Taint

These operations transform data but do not remove attacker control. If input is tainted, output is tainted.

### String Concatenation

```javascript
var url = location.href;
var msg = "Welcome to " + url;  // msg is tainted
```

Concatenation with constants does not remove taint. Attacker's payload persists in result. This is most common propagation vector.

### Template Literals

```javascript
var param = new URLSearchParams(location.search).get('q');
var html = `<div class="result">${param}</div>`;  // html is tainted
```

Template literal interpolation (`${}`) is functionally identical to string concatenation. Interpolated value is converted to string and embedded directly.

### split() and join()

```javascript
var hash = location.hash.slice(1);
var parts = hash.split('/');  // each element of parts is tainted
var rejoined = parts.join('-');  // rejoined is tainted
```

Split produces array of tainted substrings. Join recombines them. Taint persists through both operations.

### substring(), slice(), substr()

```javascript
var url = document.URL;
var fragment = url.substring(url.indexOf('#') + 1);  // fragment is tainted
```

Extracting substring of tainted value produces tainted result. Attacker controls which portion is extracted by controlling input.

### replace() — Partial Replacement

```javascript
var input = location.search.slice(1);
var cleaned = input.replace(/[<>]/g, '');  // STILL partially tainted
```

Replace removes specific characters but remaining content is still attacker-controlled. If regex is incomplete (misses encoding, misses edge cases), attacker can bypass it. Taint is preserved unless replacement is proven to neutralize ALL dangerous characters for specific sink context.

### encodeURIComponent() / encodeURI()

```javascript
var param = location.hash.slice(1);
var encoded = encodeURIComponent(param);  // tainted, but encoded
```

Encoding is context-dependent. For HTML sink like innerHTML, encoded output (`%3Cscript%3E`) is rendered as literal text, not HTML — this BREAKS taint for HTML sinks. But for JavaScript sink like `eval('var x = "' + encoded + '"')`, encoded value may still break out of string context. Always evaluate encoding against specific sink.

### Array.map(), Array.filter(), Array.reduce()

```javascript
var params = location.search.slice(1).split('&');
var decoded = params.map(p => decodeURIComponent(p));  // array of tainted values
```

Array transformation methods produce tainted output arrays if input array is tainted. Callback function's return value inherits taint of its inputs.

### Object Property Assignment

```javascript
var config = {};
config.redirect = location.hash.slice(1);  // config.redirect is tainted
```

Assigning tainted value to object property taints that property. Accessing property later retrieves tainted value.

---

## Operations That MAY Break Taint

These operations transform data in ways that may or may not preserve attacker control. Each requires case-by-case analysis.

### parseInt() / parseFloat() / Number()

```javascript
var input = location.search.match(/id=(\d+)/)[1];
var id = parseInt(input, 10);  // numeric — taint broken for injection
```

Numeric conversion strips all non-numeric content. If result is used as number (not converted back to string in dangerous context), taint is effectively broken. However: `parseInt('123<script>')` returns `123` — dangerous content is discarded by parse, not passed through.

### JSON.parse()

```javascript
var data = JSON.parse(location.hash.slice(1));  // data is an object
var name = data.name;  // name is RE-TAINTED via property access
```

`JSON.parse` itself validates that input is well-formed JSON, which limits injection (no raw HTML or JS in valid JSON). However, accessing properties of parsed object retrieves string values that are fully attacker-controlled. Taint is broken at parse boundary but restored on property access. This is common analysis mistake — analysts see `JSON.parse` and assume data is safe.

### RegExp Match Groups

```javascript
var match = location.href.match(/page=([a-zA-Z0-9]+)/);
var page = match ? match[1] : 'default';  // taint depends on regex
```

If regex is strict (character class whitelist like `[a-zA-Z0-9]+`), matched group is constrained and taint may be broken for HTML/JS injection contexts. If regex is permissive (`(.+)`, `(.*)`), match group is fully tainted. Evaluate regex character class against sink's dangerous characters.

### String.prototype.replace() — Full Sanitization

```javascript
var input = location.search.slice(1);
var safe = input.replace(/[&<>"'\/]/g, function(c) {
    return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;','/':'&#x2F;'}[c];
});
```

If replacement covers ALL characters dangerous in sink context (HTML entity encoding for innerHTML, JS escaping for eval), taint is broken. Verify completeness — missing character (e.g., backtick for template literals) preserves partial taint.

---

## Framework-Specific Propagation

### React Props Passing

```javascript
// Parent component
function Parent() {
    var q = new URLSearchParams(location.search).get('q');
    return <Child query={q} />;  // tainted prop
}

// Child component
function Child({ query }) {
    return <div dangerouslySetInnerHTML={{__html: query}} />;  // SINK
}
```

React props pass tainted values from parent to child components. Taint follows prop through component tree. Trace from source component to consuming component. Props are passed by reference for objects, so mutations in child components also reflect tainted data.

### Vue Computed Properties and Reactive Data

```javascript
// Vue component
data() {
    return { userInput: this.$route.query.q };  // tainted via route query
},
computed: {
    processedInput() {
        return this.userInput.toUpperCase();  // still tainted
    }
}
// Template: <div v-html="processedInput"></div>  — SINK
```

Vue's reactivity system propagates taint through `data`, `computed`, and `watch`. Route parameters (`this.$route.query`, `this.$route.params`, `this.$route.hash`) are primary sources in Vue applications. Taint flows through computed properties and watchers to template.

### Angular Data Binding

```typescript
// Component
ngOnInit() {
    this.content = this.route.snapshot.queryParamMap.get('content');  // tainted
}
// Template: <div [innerHTML]="content"></div>
```

Angular sanitizes `[innerHTML]` bindings by default using its DomSanitizer. Taint is broken by default sanitizer UNLESS developer calls `bypassSecurityTrustHtml()`. Search for `bypassSecurityTrust*` calls as taint-restoring operation. Route parameters (`ActivatedRoute`) are primary sources in Angular.

### Redux / Vuex / NgRx State Flow

```javascript
// Action dispatched with tainted payload
dispatch({ type: 'SET_CONTENT', payload: location.hash.slice(1) });

// Reducer stores tainted value
case 'SET_CONTENT':
    return { ...state, content: action.payload };  // state.content is tainted

// Component reads from store
const content = useSelector(state => state.content);  // tainted
```

State management libraries propagate taint through store. Tainted value dispatched in one action persists in store and can be read by any connected component. This creates temporal separation between source (dispatch) and sink (render), making manual analysis harder. Trace from action dispatch to all store consumers.

---

## Async Propagation

### Promise Chains

```javascript
fetch('/api/search?q=' + location.search.slice(1))
    .then(r => r.json())
    .then(data => {
        results.innerHTML = data.html;  // tainted if server reflects input
    });
```

Taint propagates through `.then()` callbacks. If fetch URL or body contains tainted data, and server reflects it in response, response data is tainted. This is technically reflected XSS rendered client-side, but taint analysis principle applies.

### async/await

```javascript
async function loadContent() {
    var page = new URLSearchParams(location.search).get('page');
    var resp = await fetch(`/content/${page}`);
    var html = await resp.text();
    container.innerHTML = html;  // tainted if server reflects page param
}
```

Async/await is syntactic sugar over Promises — taint propagation follows same rules. Awaited value inherits taint of resolved Promise.

### Callback Parameters

```javascript
function loadScript(url, callback) {
    var script = document.createElement('script');
    script.src = url;  // SINK if url is tainted
    script.onload = callback;
    document.head.appendChild(script);
}

loadScript(location.hash.slice(1), function() { ... });  // tainted url
```

When tainted data is passed as function argument, parameter inside function is tainted. Trace across function call boundaries by matching arguments to parameters.

### Event Handlers as Intermediate Hops

```javascript
// Step 1: Source
window.addEventListener('hashchange', function() {
    document.dispatchEvent(new CustomEvent('navigate', {
        detail: { path: location.hash.slice(1) }  // tainted
    }));
});

// Step 2: Intermediate hop
document.addEventListener('navigate', function(e) {
    renderPage(e.detail.path);  // tainted
});

// Step 3: Sink
function renderPage(path) {
    content.innerHTML = templates[path] || '<p>Page: ' + path + '</p>';  // SINK
}
```

Custom events, pub/sub systems, and event buses create indirect propagation paths that are hard to follow with simple text search. Tainted value passes through event system and emerges at different listener. Search for `CustomEvent`, `dispatchEvent`, `EventEmitter.emit`, and framework-specific event buses.
