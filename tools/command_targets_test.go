package tools

import (
	"reflect"
	"testing"
)

func TestCommandTargetsOperands(t *testing.T) {
	cases := []struct {
		name, cmd string
		want      []string
	}{
		{"python heredoc", "python3 - <<'PY'\nfrom html.parser import HTMLParser\nfrom urllib.parse import urljoin\nprint('index.html')\nPY", nil},
		{"inline code", `python3 -c 'import html.parser; print("index.html")'`, nil},
		{"relative input", "grep src index.html | sort -u > js-paths.txt", nil},
		{"expansion filename", `for i in 1 2; do echo x > "bundle-$i.js"; done`, nil},
		{"curl output", "curl https://prajvis.com -o index.html", []string{"prajvis.com"}},
		{"file upload", "curl --data-binary @index.html https://prajvis.com", []string{"prajvis.com"}},
		{"header", `curl -H 'Host: index.html' https://prajvis.com`, []string{"prajvis.com"}},
		{"path suffix", "curl https://prajvis.com/index.html", []string{"prajvis.com"}},
		{"host port", "curl target.example.com:443/a", []string{"target.example.com"}},
		{"cidr", "nmap 203.0.113.0/24", []string{"203.0.113.0"}},
		{"ipv6", "curl https://[2001:db8::1]/", []string{"2001:db8::1"}},
		{"no magic exemption", "curl https://github.com/x", []string{"github.com"}},
		{"nested shell", `bash -c 'curl https://outside.example/path'`, []string{"outside.example"}},
		{"nested substitution", `echo $(curl https://outside.example/path)`, []string{"outside.example"}},
		{"URL option", "curl --url=https://outside.example --output=index.html", []string{"outside.example"}},
		{"network bare host", "nmap -oN output.txt target.example.com", []string{"target.example.com"}},
		{"local script", "python3 scripts/scan_js.py index.html", nil},
		{"script explicit URL", "python3 scripts/scan.py https://outside.example/", []string{"outside.example"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := extractTargets(c.cmd); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
}
