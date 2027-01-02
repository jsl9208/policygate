package backup

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/settings"
	"policygate/gateway/internal/panel/store"
)

// ErrDriverSwitchBlocked indicates that restoring the snapshot would switch to
// a gateway driver or transport incompatible with active remote access.
var ErrDriverSwitchBlocked = errors.New("RA_DRIVER_SWITCH_BLOCKED")

type Service struct {
	*api.State
	Version string
	Drivers *gwdriver.Manager
	// Uses the same exclusion as publish, reapply and device overrides.
	Begin               func() (release func(), ok bool)
	PauseFuses          func() (release func(), ok bool)
	ReloadNotifications func() error
	Reconnect           func()
	ClearDevices        func()
	InvalidateKernel    func()
	write               func(string, []byte, fs.FileMode) error
}

type change struct {
	path     string
	original []byte
	mode     fs.FileMode
	existed  bool
	next     []byte
	remove   bool
	secret   bool
}

func (s *Service) isUDSTransport(next config.Runtime) bool {
	if s.Drivers != nil {
		return s.Drivers.For(next).Metadata()["is_uds_transport"] == true
	}
	if next.GatewayDriver == "legacy_ssh" {
		return false
	}
	if s.Config.Embedded && next.GatewayCtlURL == "" {
		return true
	}
	return next.GatewayCtlSocket != ""
}

func (s *Service) restore(b Bundle, withSecrets, preserveAuth bool) (int, error) {
	s.ConfigWrite.Lock()
	defer s.ConfigWrite.Unlock()
	s.Draft.Lock()
	defer s.Draft.Unlock()
	s.Nodes.Lock()
	defer s.Nodes.Unlock()
	s.Subs.Lock()
	defer s.Subs.Unlock()
	// Always acquire Live before Remote to match State's global lock order.
	s.Live.RLock()
	s.Remote.Lock()
	privateIso := s.PrivateIsolation()
	s.Live.RUnlock()
	defer s.Remote.Unlock()

	if withSecrets {
		var existingDraft struct{ Enabled bool }
		draftErr := store.ReadJSON(s.SecretsDir, "remote-access/draft.json", &existingDraft)
		draftLocked := draftErr != nil && !errors.Is(draftErr, os.ErrNotExist) || existingDraft.Enabled
		if rawDraft, ok := b.Files[draft]; ok {
			var nextDraft struct{ Enabled bool }
			if json.Unmarshal([]byte(rawDraft), &nextDraft) != nil {
				return 0, invalid
			}
			draftLocked = nextDraft.Enabled
		}
		if privateIso || draftLocked {
			var next config.Runtime
			if rawRT, ok := b.Files[runtimeFile]; ok {
				var m api.M
				if json.Unmarshal([]byte(rawRT), &m) != nil {
					return 0, invalid
				}
				var fail *api.Failure
				next, fail = settings.ValidatePanelData(s.Config, s.Settings, m)
				if fail != nil {
					return 0, invalid
				}
			} else if s.Settings != nil {
				next = s.Runtime()
			} else {
				next = s.Config.Runtime
			}
			if next.DeploymentMode == "client_only" || next.GatewayDriver != "native_agent" || !s.isUDSTransport(next) {
				return 0, ErrDriverSwitchBlocked
			}
		}
	}

	// Freeze all destinations and original modes before the first rename.
	var changes []change
	notifications := false
	routerCreds := false
	written := 0
	_, hasOpenWrtKey := b.Files["secrets/openwrt_id"]
	_, hasASUSKey := b.Files["secrets/asus_id"]
	for _, name := range slices.Sorted(maps.Keys(b.Files)) {
		if secret(name) && !withSecrets || preserveAuth && name == tokens {
			continue
		}
		raw, mode, err := s.read(name)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		root, rel := s.location(name)
		changes = append(changes, change{path: filepath.Join(root, rel), original: raw, mode: mode, existed: err == nil, next: []byte(b.Files[name]), secret: secret(name)})
		written++
		notifications = notifications || name == "secrets/notifications.json"
		if name == "secrets/unifi.env" || name == "secrets/ikuai.env" || name == "secrets/openwrt.env" || name == "secrets/openwrt_id" || name == "secrets/asus.env" || name == "secrets/asus_id" {
			routerCreds = true
		}
		// 恢复含路由器 env 但未携带对应私钥文件的凭据快照时，
		// 将清理目标机遗留私钥文件纳入同一事务变更与回滚列表。
		staleKey := ""
		if withSecrets && name == "secrets/openwrt.env" && !hasOpenWrtKey {
			staleKey = "secrets/openwrt_id"
		} else if withSecrets && name == "secrets/asus.env" && !hasASUSKey {
			staleKey = "secrets/asus_id"
		}
		if staleKey != "" {
			keyRaw, keyMode, keyErr := s.read(staleKey)
			if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
				return 0, keyErr
			}
			if keyErr == nil {
				keyRoot, keyRel := s.location(staleKey)
				if keyMode == 0 {
					keyMode = 0600
				}
				changes = append(changes, change{
					path:     filepath.Join(keyRoot, keyRel),
					original: keyRaw,
					mode:     keyMode,
					existed:  true,
					remove:   true,
					secret:   true,
				})
			}
		}
	}
	rollback := func(n int, cause error) error {
		for i := n - 1; i >= 0; i-- {
			c := changes[i]
			if c.existed {
				cause = errors.Join(cause, store.AtomicWriteMode(c.path, c.original, c.mode))
			} else if e := os.Remove(c.path); e != nil && !errors.Is(e, os.ErrNotExist) {
				cause = errors.Join(cause, e)
			}
		}
		return cause
	}
	err := s.Settings.Restore(func() error {
		for i, c := range changes {
			if c.remove {
				if e := os.Remove(c.path); e != nil && !errors.Is(e, os.ErrNotExist) {
					return rollback(i+1, e)
				}
				continue
			}
			mode := fs.FileMode(0644)
			if c.secret {
				mode = 0600
			}
			// Even the failed write may have renamed its target before fsync failed.
			if e := s.write(c.path, c.next, mode); e != nil {
				return rollback(i+1, e)
			}
		}
		if notifications && s.ReloadNotifications != nil {
			if e := s.ReloadNotifications(); e != nil {
				return rollback(len(changes), e)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if withSecrets && s.InvalidateKernel != nil {
		s.InvalidateKernel()
	}
	if withSecrets && s.Reconnect != nil {
		s.Reconnect()
	}
	if withSecrets && routerCreds && s.ClearDevices != nil {
		s.ClearDevices()
	}
	return written, nil
}
