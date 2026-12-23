package auth

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Literals from an independent PBKDF2: a changed derivation signs out every issued token and cookie.
func TestSession_MakeJWTSigningKey_DerivesAStableKeyPerSaltApartFromTheCookieKeys(t *testing.T) {
	for range 2 {
		assert.Equal(t, "6336f76816525fb2e8c82992e6bd5e9535f28162ed507f6a8e5623fa35f3fd5d",
			hex.EncodeToString(MakeJWTSigningKey("kat_salt")), "derived first, then served from the cache")
	}

	other := MakeJWTSigningKey("another_salt")
	assert.Len(t, other, 32)
	assert.NotEqual(t, MakeJWTSigningKey("kat_salt"), other)

	cookieKeys := MakeCookieStoreKey("kat_salt")
	assert.NotEqual(t, MakeJWTSigningKey("kat_salt"), cookieKeys[0])
	assert.NotEqual(t, MakeJWTSigningKey("kat_salt"), cookieKeys[1])
}

func TestSession_MakeCookieStoreKey_DerivesAStableAuthAndEncryptionKey(t *testing.T) {
	for range 2 {
		keys := MakeCookieStoreKey("kat_salt")
		require.Len(t, keys, 2)
		require.Len(t, keys[0], 64)
		require.Len(t, keys[1], 32)
		assert.Equal(t, "7b80c2c1d0aec6388638f76e8c7d4edb", hex.EncodeToString(keys[0][:16]))
		assert.Equal(t, "1bcf5fae6f61055453fb3b9d1c0aa0c5", hex.EncodeToString(keys[1][:16]))
	}
}
