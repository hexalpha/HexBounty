package tools

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"hexbounty/pkg/config"
	"hexbounty/pkg/database"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const hostTerminalImage = "host-ssh"

type hostOutput struct {
	stream database.TermlogType
	data   []byte
}

// hostTerminal owns one persistent SSH session for one flow. Commands are
// serialized because a single interactive shell is deliberately shared by all
// agents in that flow; this preserves cwd, exported variables, aliases, and
// functions without mixing command output.
type hostTerminal struct {
	cfg *config.Config

	mu        sync.Mutex
	cmdMu     sync.Mutex
	client    *ssh.Client
	sess      *ssh.Session
	stdin     io.WriteCloser
	events    chan hostOutput
	done      chan struct{}
	closed    bool
	shutdown  bool
	sessionID uint64
}

func newHostTerminal(ctx context.Context, cfg *config.Config) (*hostTerminal, error) {
	if cfg == nil || !cfg.UsesHostSSH() {
		return nil, fmt.Errorf("host-ssh terminal backend is not enabled")
	}
	if cfg.HostSSHHost == "" || cfg.HostSSHUser == "" || cfg.HostSSHKeyPath == "" || cfg.HostSSHKnownHostsPath == "" {
		return nil, fmt.Errorf("host-ssh configuration is incomplete")
	}

	client, err := dialHostSSH(ctx, cfg)
	if err != nil {
		return nil, err
	}
	terminal := &hostTerminal{cfg: cfg, client: client}
	if err := terminal.start(ctx); err != nil {
		_ = terminal.Close()
		return nil, err
	}
	return terminal, nil
}

func dialHostSSH(ctx context.Context, cfg *config.Config) (*ssh.Client, error) {
	privateKey, err := os.ReadFile(cfg.HostSSHKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read host-ssh private key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("parse host-ssh private key: %w", err)
	}
	hostKeyCallback, err := knownhosts.New(cfg.HostSSHKnownHostsPath)
	if err != nil {
		return nil, fmt.Errorf("load host-ssh known_hosts: %w", err)
	}

	port := cfg.HostSSHPort
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid host-ssh port %d", port)
	}
	address := net.JoinHostPort(cfg.HostSSHHost, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect to host-ssh endpoint %s: %w", address, err)
	}

	sshConfig := &ssh.ClientConfig{
		User:            cfg.HostSSHUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCallback,
		Timeout:         10 * time.Second,
	}
	clientConn, channels, requests, err := ssh.NewClientConn(conn, address, sshConfig)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("establish host-ssh session: %w", err)
	}
	return ssh.NewClient(clientConn, channels, requests), nil
}

func (h *hostTerminal) start(ctx context.Context) error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return fmt.Errorf("host-ssh session is closed")
	}
	h.mu.Unlock()

	sess, err := h.client.NewSession()
	if err != nil {
		return fmt.Errorf("create host-ssh session: %w", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return fmt.Errorf("open host-ssh stdout: %w", err)
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		return fmt.Errorf("open host-ssh stderr: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return fmt.Errorf("open host-ssh stdin: %w", err)
	}
	if err := sess.RequestPty("xterm-256color", 48, 160, ssh.TerminalModes{
		ssh.ECHO:          0,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}); err != nil {
		_ = sess.Close()
		return fmt.Errorf("request host-ssh PTY: %w", err)
	}

	shell := shellQuote(h.cfg.HostSSHShell)
	startDir := shellQuote(h.cfg.HostSSHStartDir)
	if err := sess.Start(fmt.Sprintf("cd -- %s && exec %s -il", startDir, shell)); err != nil {
		_ = sess.Close()
		return fmt.Errorf("start host login shell: %w", err)
	}

	h.mu.Lock()
	h.sess = sess
	h.stdin = stdin
	h.events = make(chan hostOutput, 32)
	h.done = make(chan struct{})
	h.sessionID++
	sessionID := h.sessionID
	events := h.events
	done := h.done
	h.mu.Unlock()
	go h.readStream(stdout, database.TermlogTypeStdout, events, done)
	go h.readStream(stderr, database.TermlogTypeStderr, events, done)
	go func() {
		_ = sess.Wait()
		h.markClosed(sessionID)
	}()

	ready := marker("READY")
	readyLeft, readyRight := splitMarker(ready)
	// The login shell still loads its normal aliases/functions/PATH. Disable
	// zsh's line editor for machine-submitted commands: ZLE redraws input even
	// when the PTY ECHO flag is off, leaking internal completion markers.
	initShell := "stty -echo; if [ -n \"$ZSH_VERSION\" ]; then unsetopt zle prompt_cr prompt_sp; fi; export PS1='' PROMPT='' RPS1='' RPROMPT=''; "
	if err := h.writeLocked(fmt.Sprintf(initShell+"printf '\\n%%s%%s\\n' %s %s\n", shellQuote(readyLeft), shellQuote(readyRight))); err != nil {
		return err
	}
	if err := h.consumeUntil(ctx, ready, false); err != nil {
		return fmt.Errorf("initialize host login shell: %w", err)
	}
	return nil
}

func (h *hostTerminal) readStream(reader io.Reader, stream database.TermlogType, events chan hostOutput, done chan struct{}) {
	buf := make([]byte, 4096)
	var pending []byte
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			end := 0
			for end < len(pending) && utf8.FullRune(pending[end:]) {
				_, size := utf8.DecodeRune(pending[end:])
				end += size
			}
			chunk := append([]byte(nil), pending[:end]...)
			pending = append(pending[:0], pending[end:]...)
			h.mu.Lock()
			closed := h.closed
			h.mu.Unlock()
			if closed {
				return
			}
			select {
			case events <- hostOutput{stream: stream, data: chunk}:
			case <-done:
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (h *hostTerminal) writeLocked(command string) error {
	if h.closed || h.stdin == nil {
		return fmt.Errorf("host-ssh session is not connected")
	}
	_, err := io.WriteString(h.stdin, command)
	return err
}

func (h *hostTerminal) write(command string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.writeLocked(command)
}

func (h *hostTerminal) execute(ctx context.Context, command string, cwd string, detach bool, tlp TermLogProvider, containerID int64, taskID, subtaskID *int64) (string, error) {
	h.cmdMu.Lock()
	defer h.cmdMu.Unlock()
	if !h.isRunning() {
		if err := h.reconnect(ctx); err != nil {
			return "", err
		}
	}

	h.mu.Lock()
	if h.closed || h.stdin == nil {
		h.mu.Unlock()
		return "", fmt.Errorf("host-ssh session is not connected")
	}
	stdin := h.stdin
	events := h.events
	done := h.done
	h.mu.Unlock()
	if tlp != nil {
		// This is command metadata, not an invented shell prompt. The shell's
		// cwd can change between commands in this persistent session.
		entry := fmt.Sprintf("\r\n%s[%s] command%s\r\n%s%s%s\r\n",
			ansiColorSystemMsg, time.Now().UTC().Format(time.RFC3339Nano), ansiColorReset,
			ansiColorInputCmd, command, ansiColorReset)
		if cwd != "" {
			entry += fmt.Sprintf("[requested cwd: %s]\r\n", cwd)
		}
		if _, err := tlp.PutMsg(ctx, database.TermlogTypeStdin, entry, containerID, taskID, subtaskID); err != nil {
			return "", fmt.Errorf("failed to put terminal log (stdin): %w", err)
		}
	}
	if cwd != "" {
		command = "cd -- " + shellQuote(cwd) + " && " + command
	}
	commandMarker := marker("DONE")
	markerLeft, markerRight := splitMarker(commandMarker)
	if detach {
		command = "(" + command + ") &"
	}
	wire := fmt.Sprintf("eval -- %s; __hexb_rc=$?; printf '\\036%%s%%s:%%s\\037' %s %s \"$__hexb_rc\"\n", shellQuote(command), shellQuote(markerLeft), shellQuote(markerRight))
	if _, err := io.WriteString(stdin, wire); err != nil {
		return "", fmt.Errorf("write command to host-ssh PTY: %w", err)
	}

	var output bytes.Buffer
	decoder := hostCompletionDecoder{prefix: []byte("\x1e" + commandMarker + ":")}
	cancelSent := false
	for {
		var waitCtx context.Context
		var cancel context.CancelFunc
		if cancelSent {
			waitCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		} else {
			waitCtx, cancel = context.WithCancel(ctx)
		}
		select {
		case event, ok := <-events:
			cancel()
			if !ok {
				return output.String(), fmt.Errorf("host-ssh connection closed while running command")
			}
			if event.data == nil {
				continue
			}
			visible, exitCode, complete, decodeErr := decoder.feed(event.data)
			output.Write(visible)
			hostChunkLog(ctx, tlp, event.stream, visible, containerID, taskID, subtaskID)
			if decodeErr != nil {
				return output.String(), decodeErr
			}
			if complete {
				hostChunkLog(context.WithoutCancel(ctx), tlp, database.TermlogTypeStdout,
					[]byte(fmt.Sprintf("\r\n\x1b[0m[%s] [exit code: %d]\r\n", time.Now().UTC().Format(time.RFC3339Nano), exitCode)),
					containerID, taskID, subtaskID)
				result := output.String()
				if result == "" {
					result = "[no output]"
				}
				return result + fmt.Sprintf("\n[exit code: %d]", exitCode), nil
			}
		case <-waitCtx.Done():
			cancel()
			if !cancelSent && ctx.Err() != nil {
				if _, err := stdin.Write([]byte{3}); err != nil {
					return output.String(), fmt.Errorf("cancel host-ssh command: %w", err)
				}
				cancelSent = true
				continue
			}
			return output.String(), fmt.Errorf("host-ssh command timed out or was cancelled: %w", ctx.Err())
		case <-done:
			return output.String(), fmt.Errorf("host-ssh connection closed while running command")
		}
	}
}

func (h *hostTerminal) consumeUntil(ctx context.Context, want string, logOutput bool) error {
	h.mu.Lock()
	events := h.events
	done := h.done
	h.mu.Unlock()
	var accumulated []byte
	for {
		select {
		case event, ok := <-events:
			if !ok {
				return fmt.Errorf("host-ssh connection closed")
			}
			accumulated = append(accumulated, event.data...)
			if bytes.Contains(accumulated, []byte(want)) {
				return nil
			}
			if len(accumulated) > len(want) {
				accumulated = accumulated[len(accumulated)-len(want):]
			}
			if logOutput && len(event.data) > 0 {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return fmt.Errorf("host-ssh connection closed")
		}
	}
}

// Only hold a possible completion-frame prefix. Ordinary PTY output is
// delivered immediately, including a short line arriving once per second.
type hostCompletionDecoder struct {
	prefix  []byte
	pending []byte
}

func (d *hostCompletionDecoder) feed(chunk []byte) ([]byte, int, bool, error) {
	d.pending = append(d.pending, chunk...)
	if index := bytes.Index(d.pending, d.prefix); index >= 0 {
		visible := append([]byte(nil), d.pending[:index]...)
		d.pending = d.pending[index:]
		if end := bytes.IndexByte(d.pending[len(d.prefix):], '\x1f'); end >= 0 {
			code, err := strconv.Atoi(string(d.pending[len(d.prefix) : len(d.prefix)+end]))
			if err != nil {
				return visible, 0, false, fmt.Errorf("host-ssh completion marker had invalid exit code")
			}
			d.pending = nil
			return visible, code, true, nil
		}
		if len(d.pending) > len(d.prefix)+16 {
			return visible, 0, false, fmt.Errorf("host-ssh completion marker was malformed")
		}
		return visible, 0, false, nil
	}
	keep := 0
	for n := 1; n < len(d.prefix) && n <= len(d.pending); n++ {
		if bytes.Equal(d.pending[len(d.pending)-n:], d.prefix[:n]) {
			keep = n
		}
	}
	visible := append([]byte(nil), d.pending[:len(d.pending)-keep]...)
	d.pending = append(d.pending[:0], d.pending[len(d.pending)-keep:]...)
	return visible, 0, false, nil
}

func (h *hostTerminal) reconnect(ctx context.Context) error {
	h.mu.Lock()
	if !h.closed {
		h.mu.Unlock()
		return nil
	}
	if h.shutdown {
		h.mu.Unlock()
		return fmt.Errorf("host-ssh session is closed")
	}
	oldClient := h.client
	h.client = nil
	h.sess = nil
	h.stdin = nil
	h.mu.Unlock()
	if oldClient != nil {
		_ = oldClient.Close()
	}
	client, err := dialHostSSH(ctx, h.cfg)
	if err != nil {
		return err
	}
	h.mu.Lock()
	h.client = client
	h.closed = false
	h.mu.Unlock()
	if err := h.start(ctx); err != nil {
		_ = h.Close()
		return err
	}
	return nil
}

func (h *hostTerminal) isRunning() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.closed && h.sess != nil
}

func (h *hostTerminal) cancelCurrent() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.stdin == nil {
		return fmt.Errorf("host-ssh session is not connected")
	}
	_, err := h.stdin.Write([]byte{3})
	return err
}

func (h *hostTerminal) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	h.shutdown = true
	if h.stdin != nil {
		_, _ = h.stdin.Write([]byte("exit\n"))
	}
	if h.sess != nil {
		_ = h.sess.Close()
	}
	if h.client != nil {
		_ = h.client.Close()
	}
	if h.done != nil {
		close(h.done)
		h.done = nil
	}
	h.mu.Unlock()
	return nil
}

func (h *hostTerminal) markClosed(sessionID uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.sessionID != sessionID {
		return
	}
	h.closed = true
	if h.done != nil {
		close(h.done)
		h.done = nil
	}
}

func marker(prefix string) string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("__HEXB_%s_%d__", prefix, time.Now().UnixNano())
	}
	return fmt.Sprintf("__HEXB_%s_%x__", prefix, raw[:])
}

func splitMarker(value string) (string, string) {
	cut := len(value) / 2
	return value[:cut], value[cut:]
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func hostChunkLog(ctx context.Context, tlp TermLogProvider, stream database.TermlogType, data []byte, containerID int64, taskID, subtaskID *int64) {
	if tlp == nil || len(data) == 0 {
		return
	}
	if _, err := tlp.PutMsg(ctx, stream, string(data), containerID, taskID, subtaskID); err != nil {
		// The command result remains authoritative; a log subscriber failure
		// must not terminate the host process or leak credentials.
	}
}
