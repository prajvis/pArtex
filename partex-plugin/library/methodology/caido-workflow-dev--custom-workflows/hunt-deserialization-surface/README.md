# Deserialization Surface Mapper

**ID:** `hunt-deserialization-surface`
**Category:** Injection
**Kind:** Passive
**Colour:** `#ef4444`

## What it detects

Maps insecure deserialization attack surfaces across all major serialization formats by inspecting cookies, query parameters, POST bodies, headers, and response content. Detects Java ObjectInputStream (rO0AB base64 prefix), GZip-wrapped Java serialization (H4sIAAAAAAAAAJ), Java serialization Content-Type headers, Apache Shiro `rememberMe` cookie (CVE-2016-4437 and variants), PHP object and array serialization (O:N:"" and a:N:{}), .NET BinaryFormatter (AAEAAAD prefix), .NET serialization Content-Type, ASP.NET __VIEWSTATE with format analysis (MAC-protected vs unprotected), Python pickle (gASV prefix), Ruby Marshal (BAhJ/BAgK prefix), Node.js node-serialize (_$ND_FUNC$_) and funcster (__js_function) patterns. Also detects deserialization errors in responses (ClassNotFoundException, PHP unserialize() error, Python UnpicklingError, .NET SerializationException, XStream, SnakeYAML, Jackson, Ruby Marshal errors) and serialized object response Content-Type headers. References `skills/insecure-deserialization/`.

## Detection criteria

**Request-side (serialized format detection):**
- Java: `rO0AB` prefix in cookies/params/body; `H4sIAAAAAAAAAJ` (GZip+Java); Content-Type `application/x-java-serialized-object`
- Apache Shiro: `rememberMe` cookie present
- PHP: `O:\d+:"` or `a:\d+:\{` in cookies/params/body
- .NET: `AAEAAAD` prefix; `__VIEWSTATE` parameter; Content-Type `application/x-dotnet-serialized`
- Python: `gASV` prefix in cookies/params/body
- Ruby: `BAgK` or `BAh[A-Za-z]` prefix in cookies/params/body
- Node.js: `_$ND_FUNC$_` or `__js_function` in request body

**Response-side (error and type detection):**
- Java errors: `ClassNotFoundException`, `java.io.InvalidClassException`, `java.io.StreamCorruptedException`
- PHP errors: `unserialize(): Error at offset`
- Python errors: `UnpicklingError`, `_pickle.UnpicklingError`
- .NET errors: `SerializationException`
- Java framework errors: `com.thoughtworks.xstream`, `org.yaml.snakeyaml`, `Cannot deserialize`, `MismatchedInputException`
- Ruby errors: `Marshal.load`, `Marshal::TypeError`
- Response Content-Type: `application/x-java-serialized-object`, `application/x-java-object`

## Signal output

- **Title:** `DETECT: Java Serialized Object in Request (rO0AB)`, `DETECT: GZip-Compressed Java Serialized Object in Request`, `DETECT: Java Serialization Content-Type in Request`, `DETECT: Apache Shiro rememberMe Cookie (Deserialization Target)`, `DETECT: PHP Serialized Object in Request`, `DETECT: .NET BinaryFormatter Serialized Object in Request`, `DETECT: .NET Serialization Content-Type in Request`, `DETECT: ASP.NET __VIEWSTATE Deserialization Surface (<protection-status>)`, `DETECT: Python Pickle Serialized Object in Request`, `DETECT: Base64 Session Cookie for Deserialization Investigation (<name>)`, `DETECT: Ruby Marshal Serialized Object in Request`, `DETECT: Node.js Unsafe Deserialization Pattern (<lib>)`, `DETECT: Deserialization Error in Response (<type>)`, `DETECT: Java Serialized Object in Response Content-Type`
- **Reporter:** `openhunt-detect`
- **Dedup:** `detect:hunt-deserialization-surface:<host>:<path>:<signal-slug>`

## False positive rate

**Very Low to Low** — magic byte prefixes (rO0AB, H4sIAAAAAAAJ, gASV, BAgK) are highly specific identifiers. PHP serialization format (O:N:"") is distinctive. Apache Shiro rememberMe detection is definitive. Session cookie base64 detection is informational and low-confidence. __VIEWSTATE is present on all standard ASP.NET WebForms pages and is expected, but the finding includes format analysis to distinguish protected from unprotected states.

## Next steps

- For Java (rO0AB): test with ysoserial gadget chains — CommonsCollections1-7, Spring1-2, Groovy1, JRMPClient
- For Apache Shiro: try common default keys; use shiro-exploit or ysoserial with AES-CBC encryption
- For PHP: enumerate classes with magic methods (__wakeup, __destruct, __toString); craft object injection chain
- For .NET BinaryFormatter: use ysoserial.net with TypeConfuseDelegate, ActivitySurrogateSelectorFromFile, ObjectDataProvider
- For __VIEWSTATE: check for machineKey in web.config exposure, error messages, or Padding Oracle; use ysoserial.net -p ViewState
- For Python pickle: craft __reduce__ payload; test in Flask/Django session contexts
- For Ruby Marshal: target Gem::Requirement universal gadget chain
- For Node.js node-serialize: inject IIFE payload via _$ND_FUNC$_function(){require('child_process').exec('id')}()

## Community workflow overlap

`detect-viewstate` — covers basic `__VIEWSTATE` parameter presence. This workflow extends that detection with format analysis (MAC-protected vs unprotected), and adds detection across all other major serialization formats not covered by community workflows.
