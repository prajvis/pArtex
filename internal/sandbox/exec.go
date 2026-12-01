package sandbox

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// ExecResult is the plain-data outcome of a hardened command execution.
type ExecResult struct {
	Output          string
	ExitCode        int
	TimedOut        bool
	MemoryKilled    bool
	KilledByCgroup  bool
	PeakMemoryBytes int64
	MemLimitBytes   int64
	OutputTruncated bool
	Err             error
}

// RunCommand executes one command string through the cgroup/pids/memory/timeout
// guard. extraEnv is appended to the process environment (used to inject the
// recording-proxy + CA-pin env from ProxyEnv). timeoutMS<=0 uses the configured
// default. This is the ARTEX-CC-native entry point: no norma types involved.
func RunCommand(ctx context.Context, command, workingDir string, extraEnv []string, timeoutMS int) ExecResult {
	cfg := FromEnv()
	timeout := cfg.ResolveTimeout(timeoutMS)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	shell, flags := shellCmd()
	cmd := exec.Command(shell, append(flags, command)...)
	if workingDir != "" {
		cmd.Dir = workingDir
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}

	r := Run(cctx, cfg, cmd)
	return ExecResult{
		Output:          r.Output,
		ExitCode:        r.ExitCode,
		TimedOut:        r.TimedOut,
		MemoryKilled:    r.MemoryKilled,
		KilledByCgroup:  r.KilledByCgroup,
		PeakMemoryBytes: r.PeakMemoryBytes,
		MemLimitBytes:   r.MemoryLimitBytes,
		OutputTruncated: r.OutputTruncated,
		Err:             r.Err,
	}
}

// Note returns a short, model-actionable suffix describing any non-normal
// termination (memory kill, timeout, truncation). Empty when the run was clean.
// Nothing is hidden from the caller: a kill is always surfaced.
func (e ExecResult) Note() string {
	switch {
	case e.MemoryKilled:
		return "\n\n" + FormatMemoryKilled(e.PeakMemoryBytes, e.MemLimitBytes, e.KilledByCgroup)
	case e.TimedOut:
		return "\n\n[command timed out (configured limit reached)]"
	case e.OutputTruncated:
		return "\n\n[output truncated at the configured cap]"
	}
	return ""
}

func shellCmd() (string, []string) {
	if runtime.GOOS == "windows" {
		return "powershell", []string{"-NoProfile", "-NonInteractive", "-Command"}
	}
	return "bash", []string{"-c"}
}

// ProxyEnv builds the environment that routes a child process through the
// per-tenant recording proxy and pins the recording CA. Lifted from upstream
// ARTEX agent.proxyEnv (AGPL-3.0). proxyAddr empty returns nil (no routing).
func ProxyEnv(proxyAddr, caCert string) []string {
	if strings.TrimSpace(proxyAddr) == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr,
		"NODE_USE_ENV_PROXY=1",
	}
	if strings.TrimSpace(caCert) != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}
