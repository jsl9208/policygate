package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// DataplaneHook manages optional invocations of the dataplane script (apply / clear).
// When NetworkMode is "none" or the script path is not present on disk, hooks skip cleanly.
type DataplaneHook struct {
	ScriptPath  string
	NetworkMode string
	Logs        *LogBuffer
	Timeout     time.Duration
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
	out, err := cmd.CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		if d.Logs != nil {
			d.Logs.Append("agent", "error", fmt.Sprintf("dataplane hook %q failed: %v (%s)", action, err, trimmed))
		}
		return fmt.Errorf("dataplane hook %s failed: %w", action, err)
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
