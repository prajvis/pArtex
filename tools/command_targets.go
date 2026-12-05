package tools

import (
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

var targetHostname = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$`)

// extractTargets is a preflight aid, NOT a shell/network security boundary.
// Parse shell command operands rather than searching arbitrary source text for
// dotted strings. Python imports, heredoc bodies, redirections and filenames are
// not destinations. Dynamically computed targets still require runtime controls
// and operator scope discipline; no static parser can infer arbitrary programs.
func extractTargets(command string) []string {
	seen := map[string]bool{}
	var targets []string
	add := func(raw string, bare bool) {
		host := ""
		if strings.Contains(raw, "://") {
			u, err := url.Parse(raw)
			if err != nil {
				return
			}
			host = u.Hostname()
		} else if bare {
			raw = strings.TrimPrefix(raw, "//")
			if at := strings.LastIndex(raw, "@"); at >= 0 {
				raw = raw[at+1:]
			}
			// Covers CIDR operands, host/path and host:port (including bracketed IPv6).
			raw = strings.SplitN(raw, "/", 2)[0]
			if h, _, err := net.SplitHostPort(raw); err == nil {
				raw = h
			}
			host = strings.Trim(raw, "[]")
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() || ip.IsUnspecified() {
				return
			}
		} else if !strings.Contains(host, ".") || !targetHostname.MatchString(host) {
			return
		}
		if !seen[host] {
			seen[host] = true
			targets = append(targets, host)
		}
	}
	var inspect func(string, int)
	inspect = func(text string, depth int) {
		if depth > 4 {
			return
		}
		tree, err := syntax.NewParser().Parse(strings.NewReader(text), "")
		if err != nil {
			return
		} // shell will report malformed syntax; never regex-guess
		syntax.Walk(tree, func(n syntax.Node) bool {
			call, ok := n.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			cmd := filepath.Base(commandWord(call.Args[0]))
			network := false
			switch cmd {
			case "curl", "wget", "nmap", "dig", "host", "nslookup", "ping", "ping6", "nc", "netcat", "ssh", "scp", "sftp", "ffuf", "nuclei", "httpx":
				network = true
			}
			skip := false
			for i := 1; i < len(call.Args); i++ {
				arg := commandWord(call.Args[i])
				if skip {
					skip = false
					continue
				}
				if (cmd == "bash" || cmd == "sh") && arg == "-c" && i+1 < len(call.Args) {
					inspect(commandWord(call.Args[i+1]), depth+1)
					break
				}
				// Code strings are not shell operands, and dotted imports are not hosts.
				if (strings.HasPrefix(cmd, "python") || cmd == "node" || cmd == "ruby" || cmd == "perl") && (arg == "-c" || arg == "-e") {
					skip = true
					continue
				}
				if network {
					switch arg {
					case "-o", "-O", "--output", "--output-document", "-oN", "-oX", "-oA", "-oG", "-iL", "-w", "--wordlist", "-d", "--data", "--data-raw", "--data-binary", "-H", "--header", "-A", "--user-agent", "-b", "--cookie", "-c", "--cookie-jar", "--cacert", "--cert", "--key", "--config", "-K":
						skip = true
						continue
					}
				}
				if strings.HasPrefix(arg, "--") && strings.Contains(arg, "=") {
					key, value, _ := strings.Cut(arg, "=")
					switch key {
					case "--url", "--host", "--target", "--proxy":
						add(value, true)
					}
					continue
				}
				if arg == "" || strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "./") {
					continue
				}
				add(arg, network)
			}
			return true
		})
	}
	inspect(command, 0)
	return targets
}

// Only literal shell words are interpreted. Expansion results are unknowable
// until execution; never turn a suffix such as $i.js into the hostname i.js.
func commandWord(w *syntax.Word) string {
	var b strings.Builder
	var appendParts func([]syntax.WordPart) bool
	appendParts = func(parts []syntax.WordPart) bool {
		for _, part := range parts {
			switch v := part.(type) {
			case *syntax.Lit:
				b.WriteString(v.Value)
			case *syntax.SglQuoted:
				b.WriteString(v.Value)
			case *syntax.DblQuoted:
				if !appendParts(v.Parts) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	if !appendParts(w.Parts) {
		return ""
	}
	return b.String()
}
