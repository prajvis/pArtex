package sandbox

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestRunCommandEcho(t *testing.T) {
	res := RunCommand(context.Background(), "echo hello-partex", "", nil, 0)
	if res.ExitCode != 0 || res.Err != nil {
		t.Fatalf("exit=%d err=%v out=%q", res.ExitCode, res.Err, res.Output)
	}
	if !strings.Contains(res.Output, "hello-partex") {
		t.Fatalf("output=%q", res.Output)
	}
}

func TestRunCommandExitCode(t *testing.T) {
	res := RunCommand(context.Background(), "exit 7", "", nil, 0)
	if res.ExitCode != 7 {
		t.Fatalf("want exit 7 got %d (err=%v)", res.ExitCode, res.Err)
	}
}

func TestRunCommandTimeout(t *testing.T) {
	res := RunCommand(context.Background(), "sleep 10", "", nil, 200)
	if !res.TimedOut {
		t.Fatalf("expected timeout; exit=%d err=%v", res.ExitCode, res.Err)
	}
	if n := res.Note(); !strings.Contains(n, "timed out") {
		t.Fatalf("note=%q", n)
	}
}

func TestRunCommandExtraEnv(t *testing.T) {
	res := RunCommand(context.Background(), "echo $PARTEX_TEST_VAR", "", []string{"PARTEX_TEST_VAR=routed"}, 0)
	if !strings.Contains(res.Output, "routed") {
		t.Fatalf("extra env not applied: %q", res.Output)
	}
}

func TestProxyEnv(t *testing.T) {
	env := ProxyEnv("http://127.0.0.1:8788", "/tmp/ca.pem")
	j := strings.Join(env, "\n")
	for _, want := range []string{
		"HTTP_PROXY=http://127.0.0.1:8788", "HTTPS_PROXY=http://127.0.0.1:8788",
		"ALL_PROXY=http://127.0.0.1:8788", "SSL_CERT_FILE=/tmp/ca.pem",
		"CURL_CA_BUNDLE=/tmp/ca.pem", "REQUESTS_CA_BUNDLE=/tmp/ca.pem",
	} {
		if !strings.Contains(j, want) {
			t.Errorf("ProxyEnv missing %q", want)
		}
	}
	if ProxyEnv("", "") != nil {
		t.Error("empty proxyAddr must yield nil env")
	}
}

func TestRunCommandMemoryKill(t *testing.T) {
	t.Setenv(EnvToolMemoryLimitMB, "128")
	if !FromEnv().RSSWatchdogAvailable() && !CgroupV2Available() {
		t.Skip("no memory enforcement (cgroup v2 / watchdog) available in this environment")
	}
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		if _, err2 := execLook(); err2 != nil {
			t.Skip("python3 not available for allocation")
		}
	}
	// Allocate ~600MiB, well over the 128MiB cap.
	res := RunCommand(context.Background(), "python3 -c \"x=bytearray(600*1024*1024); import time; time.sleep(5)\"", "", nil, 10000)
	if !res.MemoryKilled {
		t.Fatalf("expected memory kill; exit=%d timedout=%v err=%v", res.ExitCode, res.TimedOut, res.Err)
	}
}

func execLook() (string, error) { return "", os.ErrNotExist }
