package database

import (
	"context"
	"errors"
	"github.com/stretchr/testify/require"
	"net"
	"testing"
	"time"
)

func TestTenantReadinessRecoversTransientDockerDNS(t *testing.T) {
	count := 0
	err := waitForTenantDatabase(context.Background(), func(context.Context) error {
		count++
		if count < 3 {
			return &net.DNSError{Err: "server misbehaving", Name: "pgvector"}
		}
		return nil
	}, time.Millisecond)
	require.NoError(t, err)
	require.Equal(t, 3, count)
}
func TestTenantReadinessDoesNotRetryCredentialsAndRespectsDeadline(t *testing.T) {
	count := 0
	credentials := errors.New("authentication rejected")
	require.ErrorIs(t, waitForTenantDatabase(context.Background(), func(context.Context) error { count++; return credentials }, time.Millisecond), credentials)
	require.Equal(t, 1, count)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, waitForTenantDatabase(ctx, func(context.Context) error { return &net.DNSError{Err: "unavailable"} }, time.Millisecond), context.DeadlineExceeded)
}
