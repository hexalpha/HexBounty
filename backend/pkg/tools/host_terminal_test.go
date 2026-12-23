package tools

import (
	"context"
	"github.com/stretchr/testify/require"
	"os"
	"hexbounty/pkg/config"
	"hexbounty/pkg/database"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHostCompletionDecoderPreservesSplitTerminalBytes(t *testing.T) {
	for size := 1; size <= 80; size++ {
		d := hostCompletionDecoder{prefix: []byte("\x1e__HEXB_DONE_TEST__:")}
		visible := "\x1b[31mRED_TEST\x1b[0m\r\nLINE_1\r\nLINE_2\r\nUTF8: नमस्ते\r\n"
		wire := visible + "\x1e__HEXB_DONE_TEST__:7\x1f"
		var output strings.Builder
		complete := false
		for offset := 0; offset < len(wire); offset += size {
			chunk, code, done, err := d.feed([]byte(wire[offset:min(offset+size, len(wire))]))
			require.NoError(t, err)
			output.Write(chunk)
			if done {
				require.Equal(t, 7, code)
				complete = true
			}
		}
		require.True(t, complete)
		require.Equal(t, visible, output.String())
	}
	d := hostCompletionDecoder{prefix: []byte("\x1e__HEXB_DONE_TEST__:")}
	chunk, _, done, err := d.feed([]byte("LIVE_1\r\n"))
	require.NoError(t, err)
	require.False(t, done)
	require.Equal(t, "LIVE_1\r\n", string(chunk))
}

type liveHostLog struct {
	TermLogProvider
	mu     sync.Mutex
	chunks []string
	times  []time.Time
}

func (l *liveHostLog) PutMsg(_ context.Context, _ database.TermlogType, msg string, _ int64, _, _ *int64) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.chunks = append(l.chunks, msg)
	l.times = append(l.times, time.Now())
	return int64(len(l.chunks)), nil
}

func TestHostTerminalLivePTY(t *testing.T) {
	if os.Getenv("HEXB_HOST_TERMINAL_LIVE_TEST") != "1" {
		t.Skip("explicit host SSH integration opt-in required")
	}
	cfg := &config.Config{TerminalBackend: "host-ssh", HostSSHHost: "host.docker.internal", HostSSHPort: 22, HostSSHUser: "kali_hex", HostSSHKeyPath: "/run/hexbounty/id_ed25519", HostSSHKnownHostsPath: "/run/hexbounty/known_hosts", HostSSHShell: "/usr/bin/zsh", HostSSHStartDir: "/home/assessment-user"}
	expectedUser := "kali_hex"
	if os.Getenv("HEXB_HOST_TERMINAL_FIXTURE") == "1" {
		cfg, expectedUser = ownedTerminalFixture(t)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	host, err := newHostTerminal(ctx, cfg)
	require.NoError(t, err)
	defer host.Close()
	log := &liveHostLog{}
	result, err := host.execute(ctx, "printf '\\033[31mRED_TEST\\033[0m\\n'; printf 'LINE_1\\r\\nLINE_2\\r\\n'; for i in 1 2 3; do echo \"LIVE_$i\"; sleep 1; done; whoami; printf 'HOSTNAME='; hostname; pwd; echo \"$SHELL\"", "", false, log, 1, nil, nil)
	require.NoError(t, err)
	require.Contains(t, result, "\x1b[31mRED_TEST\x1b[0m")
	require.NotContains(t, result, "__HEXB_")
	require.NotContains(t, result, "[?2004")
	for _, line := range []string{"LINE_1", "LINE_2", "LIVE_1", "LIVE_2", "LIVE_3", expectedUser, "/usr/bin/zsh"} {
		count := 0
		for _, actual := range strings.Split(result, "\n") {
			if strings.TrimSpace(actual) == line {
				count++
			}
		}
		require.Equal(t, 1, count, line)
	}
	log.mu.Lock()
	first, second := time.Time{}, time.Time{}
	for i, chunk := range log.chunks {
		if strings.Contains(chunk, "LIVE_1") {
			first = log.times[i]
		}
		if strings.Contains(chunk, "LIVE_2") {
			second = log.times[i]
		}
	}
	logged := strings.Join(log.chunks, "")
	log.mu.Unlock()
	require.Contains(t, logged, "[exit code: 0]")
	require.False(t, first.IsZero())
	require.Greater(t, second.Sub(first), 700*time.Millisecond)
	t.Logf("real Kali SSH PTY: colours/CRLF/UTF-8 preserved, no internal markers; LIVE_1 to LIVE_2 delta=%s", second.Sub(first))
	result, err = host.execute(ctx, "cd /tmp; export HEXBOUNTY_PTY_TEST=working", "", false, nil, 1, nil, nil)
	require.NoError(t, err)
	result, err = host.execute(ctx, "pwd; echo \"$HEXBOUNTY_PTY_TEST\"; sh -c 'echo STDERR_TEST >&2; exit 7'", "", false, log, 1, nil, nil)
	require.NoError(t, err)
	require.Contains(t, result, "/tmp")
	require.Contains(t, result, "working")
	require.Contains(t, result, "STDERR_TEST")
	require.Contains(t, result, "[exit code: 7]")
	log.mu.Lock()
	logged = strings.Join(log.chunks, "")
	log.mu.Unlock()
	require.Contains(t, logged, "STDERR_TEST")
	require.Equal(t, 1, strings.Count(logged, "[exit code: 7]"))
	short, cancelShort := context.WithTimeout(ctx, 300*time.Millisecond)
	_, _ = host.execute(short, "sleep 60", "", false, nil, 1, nil, nil)
	cancelShort()
	result, err = host.execute(ctx, "echo AFTER_CANCEL", "", false, nil, 1, nil, nil)
	require.NoError(t, err)
	require.Contains(t, result, "AFTER_CANCEL")
}
