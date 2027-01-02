package gateway

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// DataplaneHook manages optional invocations of the dataplane script (apply / clear).
// When NetworkMode is "none" or the script path is not present on disk, hooks skip cleanly.
type DataplaneHook struct {
	ScriptPath   string
	NetworkMode  string
	Logs         *LogBuffer
	Timeout      time.Duration
	EnvOverrides map[string]string
}

func NewDataplaneHook(scriptPath string, logs *LogBuffer) *DataplaneHook {
	return &DataplaneHook{
		ScriptPath: strings.TrimSpace(scriptPath),
		Logs:       logs,
		Timeout:    15 * time.Second,
	}
}

func (d *DataplaneHook) Available() bool {
	if d == nil || d.ScriptPath == "" {
		return false
	}
	st, err := os.Stat(d.ScriptPath)
	if err != nil || st.IsDir() {
		return false
	}
	return st.Mode().Perm()&0111 != 0
}

func (d *DataplaneHook) Run(ctx context.Context, action string) error {
	if d != nil && strings.EqualFold(strings.TrimSpace(d.NetworkMode), "none") {
		if d.Logs != nil {
			d.Logs.Append("agent", "info", fmt.Sprintf("dataplane hook %q skipped (network_mode=none)", action))
		}
		return nil
	}
	if !d.Available() {
		if d != nil && d.Logs != nil {
			d.Logs.Append("agent", "info", fmt.Sprintf("dataplane hook %q skipped (script not installed)", action))
		}
		return nil
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, d.ScriptPath, action)
	if len(d.EnvOverrides) > 0 {
		cmd.Env = mergeEnv(os.Environ(), d.EnvOverrides)
	}
	// Cancel ip/nft children with their shell so no delayed mutation races clear.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	// Bound pipe draining even if a hook subprocess outlives its shell.
	cmd.WaitDelay = 250 * time.Millisecond
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if d.Logs != nil {
			detail = d.Logs.Redact(detail)
		} else {
			detail = redactText(detail, nil)
		}
		failure := fmt.Errorf("dataplane hook %s failed: %w", action, err)
		if detail != "" {
			failure = fmt.Errorf("%w: %s", failure, detail)
		}
		if d.Logs != nil {
			d.Logs.Append("agent", "error", failure.Error())
		}
		return failure
	}
	if d.Logs != nil {
		msg := fmt.Sprintf("dataplane hook %q completed", action)
		if trimmed != "" {
			msg = fmt.Sprintf("%s: %s", msg, trimmed)
		}
		d.Logs.Append("agent", "info", msg)
	}
	return nil
}

func mergeEnv(env []string, overrides map[string]string) []string {
	out := make([]string, 0, len(env)+len(overrides))
	for _, item := range env {
		key, _, _ := strings.Cut(item, "=")
		if _, replaced := overrides[key]; !replaced {
			out = append(out, item)
		}
	}
	for key, value := range overrides {
		out = append(out, key+"="+value)
	}
	return out
}
