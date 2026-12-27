package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
)

const (
	PBKDF2Iterations = 100000
	KeySize          = chacha20poly1305.KeySize   // 32 bytes
	NonceSize        = chacha20poly1305.NonceSize // 12 bytes
	SaltSize         = 16
)

// NewSalt returns a random 16-byte salt encoded as lowercase hex.
func NewSalt() (string, error) {
	b := make([]byte, SaltSize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// DeriveLookupHash computes the room lookup identifier sent to the server.
// Because it uses a fixed public domain prefix ("agentroom-room-lookup-v1:") and
// does NOT depend on the per-room random salt, the server can locate the room
// from the passcode hash WITHOUT storing or receiving the plaintext passcode.
func DeriveLookupHash(passcode string) string {
	code := strings.TrimSpace(passcode)
	sum := sha256.Sum256([]byte("agentroom-room-lookup-v1:" + code))
	return hex.EncodeToString(sum[:])
}

// DeriveRoomKey derives the 32-byte ChaCha20-Poly1305 key using PBKDF2-SHA256
// with the room's random salt. The server never receives this derived key.
func DeriveRoomKey(passcode, saltHex string) ([]byte, error) {
	salt, err := hex.DecodeString(strings.TrimSpace(saltHex))
	if err != nil || len(salt) == 0 {
		return nil, fmt.Errorf("invalid salt")
	}
	key := pbkdf2.Key([]byte("agentroom-e2ee-v1:"+strings.TrimSpace(passcode)), salt, PBKDF2Iterations, KeySize, sha256.New)
	return key, nil
}

// Encrypt encrypts UTF-8 plaintext with ChaCha20-Poly1305 (RFC 8439).
// Output is base64(nonce[12] || ciphertext || tag[16]).
func Encrypt(key []byte, plaintext string) (string, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt decodes base64(nonce[12] || ciphertext || tag[16]) and decrypts it.
func Decrypt(key []byte, encoded string) (string, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	if len(raw) < NonceSize+aead.Overhead() {
		return "", errors.New("ciphertext too short")
	}
	nonce := raw[:NonceSize]
	ct := raw[NonceSize:]
	plain, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt failed: %w", err)
	}
	return string(plain), nil
}

var passphraseWords = []string{
	"amber", "apple", "atlas", "bloom", "breeze", "cedar", "cloud", "comet",
	"coral", "crane", "delta", "ember", "falcon", "fjord", "forest", "glacier",
	"harbor", "hazel", "horizon", "ivory", "jasper", "lagoon", "lantern", "lotus",
	"maple", "meadow", "meteor", "mist", "nebula", "oasis", "olive", "opal",
	"orchid", "pebble", "phoenix", "pine", "prism", "quartz", "raven", "river",
	"sage", "silver", "solstice", "spark", "spruce", "star", "stone", "summit",
	"timber", "topaz", "tulip", "valley", "velvet", "willow", "zephyr", "zenith",
}

// GeneratePassphrase generates a readable passphrase like "cedar-cloud-lotus-4821".
func GeneratePassphrase() string {
	pick := func(n int) int {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
		if err != nil {
			return 0
		}
		return int(v.Int64())
	}
	w1 := passphraseWords[pick(len(passphraseWords))]
	w2 := passphraseWords[pick(len(passphraseWords))]
	w3 := passphraseWords[pick(len(passphraseWords))]
	num := pick(9000) + 1000
	return fmt.Sprintf("%s-%s-%s-%d", w1, w2, w3, num)
}

// GenerateRandomCode generates a random alphanumeric passcode of the given length (min 12).
func GenerateRandomCode(length int) string {
	if length < 12 {
		length = 12
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	out := make([]byte, length)
	for i := range out {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			out[i] = 'X'
			continue
		}
		out[i] = alphabet[v.Int64()]
	}
	return string(out)
}
