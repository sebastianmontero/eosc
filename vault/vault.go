package vault

import (
	"encoding/json"
	"fmt"
	"os"

	"encoding/hex"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
	eos "github.com/sebastianmontero/eos-go"
	"github.com/sebastianmontero/eos-go/ecc"
)

// Vault represents an `eosc` wallet.  It contains the encrypted
// material to load a KeyBag, which is the signing provider for
// signing transactions using the `eos-go` library (which includes the
// embedded keosd-compatible wallet).
type Vault struct {
	Kind    string `json:"kind"`
	Version int    `json:"version"`
	Comment string `json:"comment"`

	SecretBoxWrap       string `json:"secretbox_wrap"`
	SecretBoxCiphertext string `json:"secretbox_ciphertext"`

	KeyBag  *eos.KeyBag `json:"-"`
	EthKeys []string    `json:"-"`
}

type vaultContent struct {
	Keys    []*ecc.PrivateKey `json:"keys"`
	EthKeys []string          `json:"eth_keys"`
}

// type ShamirWrapping struct {
// 	Shares    int      `json:"shares"`
// 	Threshold int      `json:"threshold"`
// 	Parts     [][]byte `json:"parts"`
// }

// NewVaultFromWalletFile returns a new Vault instance from the
// provided filename of an eos wallet.
func NewVaultFromWalletFile(filename string) (*Vault, error) {
	v := NewVault()
	fl, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer fl.Close()

	err = json.NewDecoder(fl).Decode(&v)
	if err != nil {
		return nil, err
	}

	return v, nil
}

// NewVaultFromKeysFile creates a new Vault from the keys in the
// provided keys file.
// keysFile should be formatted with a single private key per line
func NewVaultFromKeysFile(keysFile string) (*Vault, error) {
	v := NewVault()
	if err := v.KeyBag.ImportFromFile(keysFile); err != nil {
		return nil, err
	}
	return v, nil
}

// NewVaultFromSingleKey creates a new Vault from the provided
// private key.
func NewVaultFromSingleKey(privKey string) (*Vault, error) {
	v := NewVault()
	key, err := ecc.NewPrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("import private key: %s", err)
	}
	v.KeyBag.Keys = append(v.KeyBag.Keys, key)
	return v, nil
}

// NewVault returns an empty vault, unsaved and with no keys.
func NewVault() *Vault {
	return &Vault{
		Kind:    "eosc-vault-wallet",
		Version: 1,
		KeyBag:  eos.NewKeyBag(),
	}
}

// NewKeyPair creates a new EOS keypair, saves the private key in the
// local wallet and returns the public key. It does NOT save the
// wallet, you better do that soon after.
func (v *Vault) NewKeyPair() (pub ecc.PublicKey, err error) {
	privKey, err := ecc.NewRandomPrivateKey()
	if err != nil {
		return
	}

	v.KeyBag.Keys = append(v.KeyBag.Keys, privKey)

	pub = privKey.PublicKey()
	return
}

// NewEthKeyPair creates a new Ethereum keypair, saves the private key in
// the Vault and returns the public address.
func (v *Vault) NewEthKeyPair() (addr string, err error) {
	key, err := crypto.GenerateKey()
	if err != nil {
		return "", err
	}

	keyBytes := crypto.FromECDSA(key)
	keyHex := hex.EncodeToString(keyBytes)

	return v.AddEthPrivateKey("0x" + keyHex)
}

// AddEOSPrivateKey appends the provided private key into the Vault's KeyBag
func (v *Vault) AddEOSPrivateKey(privateKey *ecc.PrivateKey) (pub ecc.PublicKey) {
	v.KeyBag.Keys = append(v.KeyBag.Keys, privateKey)
	pub = privateKey.PublicKey()
	return
}

func (v *Vault) AddPrivateKey(key string) (string, error) {
	// Try parsing as EOS private key
	if eosKey, err := ecc.NewPrivateKey(key); err == nil {
		pub := v.AddEOSPrivateKey(eosKey)
		return pub.String(), nil
	}
	// Fallback to Ethereum private key
	return v.AddEthPrivateKey(key)
}

func (v *Vault) AddEthPrivateKey(privateKey string) (string, error) {
	addr, err := v.GetEthAddressFromPrivateKey(privateKey)
	if err != nil {
		return "", err
	}

	v.EthKeys = append(v.EthKeys, privateKey)
	return addr, nil
}

func (v *Vault) GetEthPrivateKeyByAddress(address string) (string, error) {
	for _, key := range v.EthKeys {
		addr, err := v.GetEthAddressFromPrivateKey(key)
		if err != nil {
			continue
		}
		if strings.EqualFold(addr, address) {
			return key, nil
		}
	}
	return "", fmt.Errorf("key not found for address: %s", address)
}

func (v *Vault) GetEthAddressFromPrivateKey(privateKey string) (string, error) {
	privKey, err := crypto.HexToECDSA(strings.TrimPrefix(privateKey, "0x"))
	if err != nil {
		return "", fmt.Errorf("invalid private key: %s", err)
	}
	addr := crypto.PubkeyToAddress(privKey.PublicKey)
	return addr.Hex(), nil
}

// PrintPublicKeys prints a PublicKey corresponding to each PrivateKey in the Vault's
// KeyBag.
func (v *Vault) PrintPublicKeys() {
	fmt.Printf("Public keys contained within (%d in total):\n", len(v.KeyBag.Keys))
	for _, key := range v.KeyBag.Keys {
		fmt.Println("-", key.PublicKey().String())
	}
}

func (v *Vault) PrintPrivateKeys() {
	fmt.Printf("Private keys contained within (%d in total):\n", len(v.KeyBag.Keys))
	for _, key := range v.KeyBag.Keys {
		fmt.Printf("- %s (corresponds to %s)\n", key, key.PublicKey())
	}
}

func (v *Vault) PrintEthPrivateKeys() {
	fmt.Printf("Eth private keys contained within (%d in total):\n", len(v.EthKeys))
	for _, key := range v.EthKeys {
		addr, err := v.GetEthAddressFromPrivateKey(key)
		if err != nil {
			fmt.Printf("- %s (invalid key)\n", key)
		} else {
			fmt.Printf("- %s (corresponds to %s)\n", key, addr)
		}
	}
}

func (v *Vault) PrintEthPublicKeys() {
	fmt.Printf("Eth public keys contained within (%d in total):\n", len(v.EthKeys))
	for _, key := range v.EthKeys {
		addr, err := v.GetEthAddressFromPrivateKey(key)
		if err != nil {
			fmt.Printf("- (invalid key)\n")
		} else {
			fmt.Printf("- %s\n", addr)
		}
	}
}

// WriteToFile writes the Vault to disk. You need to encrypt before
// writing to file, otherwise you might lose much :)
func (v *Vault) WriteToFile(filename string) error {
	cnt, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}

	fl, err := os.OpenFile(filename, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}

	_, err = fl.Write(cnt)
	if err != nil {
		fl.Close()
		return err
	}

	return fl.Close()
}

func (v *Vault) Open(boxer SecretBoxer) error {
	data, err := boxer.Open(v.SecretBoxCiphertext)
	if err != nil {
		return err
	}

	var content vaultContent
	err = json.Unmarshal(data, &content)
	if err != nil {
		// Try to unmarshal as KeyBag for backward compatibility (only keys array)
		err = json.Unmarshal(data, v.KeyBag)
		if err != nil {
			return err
		}
	} else {
		v.KeyBag.Keys = content.Keys
		v.EthKeys = content.EthKeys
	}

	return nil
}

func (v *Vault) Seal(boxer SecretBoxer) error {
	content := vaultContent{
		Keys:    v.KeyBag.Keys,
		EthKeys: v.EthKeys,
	}

	payload, err := json.Marshal(content)
	if err != nil {
		return err
	}

	v.SecretBoxWrap = boxer.WrapType()
	cipherText, err := boxer.Seal(payload)
	if err != nil {
		return err
	}

	v.SecretBoxCiphertext = cipherText
	return nil
}
