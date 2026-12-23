package config

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestHostTerminalCommandPolicyConfiguration(t *testing.T) {
	for _, mode := range []string{"exact", "scoped", "unrestricted", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("HEXB_TERMINAL_BACKEND", "host-ssh")
			t.Setenv("HEXB_HOST_TERMINAL_COMMAND_POLICY", mode)
			cfg := &Config{}
			loadHostTerminalEnvironment(cfg)
			if mode == "invalid" {
				require.Error(t, cfg.ValidateHostTerminalCommandPolicy())
				return
			}
			require.NoError(t, cfg.ValidateHostTerminalCommandPolicy())
			require.Equal(t, mode, cfg.HostTerminalPolicyMode())
			cfg.TerminalBackend = "docker"
			require.Equal(t, "exact", cfg.HostTerminalPolicyMode(), "Docker rollback never inherits unrestricted authority")
		})
	}
}
