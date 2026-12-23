package docker

import (
	"context"
	"errors"
	"github.com/stretchr/testify/require"
	"net"
	"testing"
	"time"
)

func TestCandidateDockerRestorationReadiness(t *testing.T) {
	calls := 0
	err := waitCandidateDocker(context.Background(), func(context.Context) error {
		calls++
		if calls < 3 {
			return &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
		}
		return nil
	}, time.Millisecond)
	require.NoError(t, err)
	require.Equal(t, 3, calls)
	denied := errors.New("HTTP 403")
	calls = 0
	require.ErrorIs(t, waitCandidateDocker(context.Background(), func(context.Context) error { calls++; return denied }, time.Millisecond), denied)
	require.Equal(t, 1, calls)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, waitCandidateDocker(ctx, func(context.Context) error { return &net.DNSError{Err: "not ready"} }, time.Millisecond), context.DeadlineExceeded)
}
