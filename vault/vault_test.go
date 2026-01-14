package vault

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sebastianmontero/eos-go/ecc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type MockBoxer struct {
	CapturedPayload []byte
}

func (m *MockBoxer) Seal(in []byte) (string, error) {
	m.CapturedPayload = in
	return "mock_ciphertext", nil
}

func (m *MockBoxer) Open(in string) ([]byte, error) {
	return m.CapturedPayload, nil
}

func (m *MockBoxer) WrapType() string {
	return "mock"
}

func TestBackwardCompatibility(t *testing.T) {
	// Create a payload in the old format (only keys)
	privKey, _ := ecc.NewRandomPrivateKey()
	oldPayload := struct {
		Keys []*ecc.PrivateKey `json:"keys"`
	}{
		Keys: []*ecc.PrivateKey{privKey},
	}
	data, err := json.Marshal(oldPayload)
	require.NoError(t, err)

	boxer := &MockBoxer{CapturedPayload: data}
	v := NewVault()
	v.SecretBoxCiphertext = "mock_ciphertext"

	err = v.Open(boxer)
	require.NoError(t, err)
	assert.Equal(t, 1, len(v.KeyBag.Keys))
	assert.Equal(t, privKey.String(), v.KeyBag.Keys[0].String())
	assert.Empty(t, v.EthKeys)
}

func TestNewFunctionality(t *testing.T) {
	v := NewVault()
	eosKey, _ := ecc.NewRandomPrivateKey()
	v.AddEOSPrivateKey(eosKey)
	ethKey := "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	_, err := v.AddEthPrivateKey(ethKey)
	require.NoError(t, err)

	boxer := &MockBoxer{}
	err = v.Seal(boxer)
	require.NoError(t, err)

	// Verify the sealed payload contains both keys
	var content vaultContent
	err = json.Unmarshal(boxer.CapturedPayload, &content)
	require.NoError(t, err)
	assert.Equal(t, 1, len(content.Keys))
	assert.Equal(t, 1, len(content.EthKeys))
	assert.Equal(t, eosKey.String(), content.Keys[0].String())
	assert.Equal(t, ethKey, content.EthKeys[0])

	// Create a new vault and open it with the sealed payload
	v2 := NewVault()
	v2.SecretBoxCiphertext = "mock_ciphertext"
	err = v2.Open(boxer)
	require.NoError(t, err)

	assert.Equal(t, 1, len(v2.KeyBag.Keys))
	assert.Equal(t, 1, len(v2.EthKeys))
	assert.Equal(t, eosKey.String(), v2.KeyBag.Keys[0].String())
	assert.Equal(t, ethKey, v2.EthKeys[0])
}

func TestGetEthPrivateKeyByAddress(t *testing.T) {
	v := NewVault()
	// Private Key: 0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d
	// Address: 0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1
	privKey := "0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
	expectedAddr := "0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1"

	addr, err := v.AddEthPrivateKey(privKey)
	require.NoError(t, err)
	assert.Equal(t, expectedAddr, addr)

	// Test exact match
	foundKey, err := v.GetEthPrivateKeyByAddress(expectedAddr)
	require.NoError(t, err)
	assert.Equal(t, privKey, foundKey)

	// Test case insensitive match
	foundKey, err = v.GetEthPrivateKeyByAddress("0x90f8bf6a479f320ead074411a4b0e7944ea8c9c1")
	require.NoError(t, err)
	assert.Equal(t, privKey, foundKey)

	// Test not found
	_, err = v.GetEthPrivateKeyByAddress("0x0000000000000000000000000000000000000000")
	assert.Error(t, err)
}

func TestGenericAddPrivateKey(t *testing.T) {
	v := NewVault()

	// Test EOS Key
	eosKey, _ := ecc.NewRandomPrivateKey()
	pub, err := v.AddPrivateKey(eosKey.String())
	require.NoError(t, err)
	assert.Equal(t, eosKey.PublicKey().String(), pub)
	assert.Equal(t, 1, len(v.KeyBag.Keys))
	assert.Empty(t, v.EthKeys)

	// Test Eth Key
	ethKey := "0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"
	expectedAddr := "0x90F8bf6A479f320ead074411a4B0e7944Ea8c9C1"
	pub, err = v.AddPrivateKey(ethKey)
	require.NoError(t, err)
	assert.Equal(t, expectedAddr, pub)
	assert.Equal(t, 1, len(v.EthKeys))
	assert.Equal(t, 1, len(v.KeyBag.Keys)) // Still 1 EOS key from before

	// Test Invalid Key
	_, err = v.AddPrivateKey("invalid_key")
	assert.Error(t, err)
}

func TestNewEthKeyPair(t *testing.T) {
	v := NewVault()
	addr, err := v.NewEthKeyPair()
	require.NoError(t, err)
	
	// Address should be a hex string starting with 0x and have correct length (20 bytes = 40 hex chars + 2 for 0x = 42)
	assert.True(t, strings.HasPrefix(addr, "0x"))
	assert.Equal(t, 42, len(addr))
	
	assert.Equal(t, 1, len(v.EthKeys))
	
    // Verify stored key starts with 0x
    storedKey := v.EthKeys[0]
    assert.True(t, strings.HasPrefix(storedKey, "0x"))
    
    // Verify we can retrieve it back by address
    foundKey, err := v.GetEthPrivateKeyByAddress(addr)
    require.NoError(t, err)
    assert.Equal(t, storedKey, foundKey)
}
