package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"hexbounty/pkg/config"
	"sync"
	"testing"
	"time"
)

// Test-only real SSH/PTY endpoint. Its only client key is ephemeral and pinned;
// no system SSH configuration, authorized_keys, live account or shell API changes.
func ownedTerminalFixture(t *testing.T) (*config.Config, string) {
	t.Helper()
	folder := t.TempDir()
	current, err := user.Current()
	require.NoError(t, err)
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	clientPublic, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	encoded, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	keyPath := filepath.Join(folder, "client.key")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0600))
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(hostPrivate)
	require.NoError(t, err)
	server := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != current.Username || !bytes.Equal(key.Marshal(), clientPublic.Marshal()) {
			return nil, os.ErrPermission
		}
		return &ssh.Permissions{}, nil
	}}
	server.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	known := filepath.Join(folder, "known_hosts")
	require.NoError(t, os.WriteFile(known, []byte(knownhosts.Line([]string{listener.Addr().String()}, signer.PublicKey())+"\n"), 0600))
	ctx, stop := context.WithTimeout(context.Background(), 45*time.Second)
	var mu sync.Mutex
	connections := []net.Conn{}
	t.Cleanup(func() {
		stop()
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range connections {
			_ = conn.Close()
		}
	})
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections = append(connections, raw)
			mu.Unlock()
			go func() {
				connection, channels, requests, err := ssh.NewServerConn(raw, server)
				if err != nil {
					_ = raw.Close()
					return
				}
				defer connection.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "session" {
						_ = incoming.Reject(ssh.UnknownChannelType, "test session only")
						continue
					}
					channel, requests, err := incoming.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer channel.Close()
						var terminal *os.File
						for request := range requests {
							switch request.Type {
							case "pty-req":
								_ = request.Reply(true, nil)
							case "exec":
								var payload struct{ Command string }
								if ssh.Unmarshal(request.Payload, &payload) != nil || payload.Command != "cd -- "+shellQuote(folder)+" && exec '/usr/bin/zsh' -il" {
									_ = request.Reply(false, nil)
									return
								}
								cmd := exec.CommandContext(ctx, "/usr/bin/zsh", "-f", "-i")
								cmd.Dir = folder
								cmd.Env = []string{"HOME=" + folder, "PATH=/usr/bin:/bin", "SHELL=/usr/bin/zsh", "TERM=xterm-256color", "LANG=C", "PS1="}
								terminal, err = pty.Start(cmd)
								if err != nil {
									_ = request.Reply(false, nil)
									return
								}
								_ = request.Reply(true, nil)
								defer terminal.Close()
								go func() { _, _ = io.Copy(terminal, channel) }()
								go func() { _, _ = io.Copy(channel, terminal); _ = channel.Close() }()
								go func() { _ = cmd.Wait(); _ = terminal.Close(); _ = channel.Close() }()
							case "window-change":
								_ = request.Reply(true, nil)
							default:
								_ = request.Reply(false, nil)
							}
						}
						if terminal != nil {
							_ = terminal.Close()
						}
					}()
				}
			}()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	return &config.Config{TerminalBackend: "host-ssh", HostSSHHost: "127.0.0.1", HostSSHPort: port, HostSSHUser: current.Username, HostSSHKeyPath: keyPath, HostSSHKnownHostsPath: known, HostSSHShell: "/usr/bin/zsh", HostSSHStartDir: folder}, current.Username
}
