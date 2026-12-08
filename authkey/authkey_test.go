package authkey

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestPasswordDerivationKnownAnswers(t *testing.T) {
	// Independently calculated with Python hashlib.pbkdf2_hmac (OpenSSL),
	// not this implementation or the protocol mock:
	// hashlib.pbkdf2_hmac("sha256", password_bytes, b"Yubico", 10000, 32)
	// Parameters and UTF-8 handling match Yubico's reference implementation:
	// https://developers.yubico.com/python-yubihsm/API_Documentation/_modules/yubihsm/utils.html
	for _, test := range []struct {
		name, password, want string
	}{
		{"default password", "password", "090b47dbed595654901dee1cc655e420592fd483f759e29909a04c4505d2ce0a"},
		{"empty", "", "79ea1e5059ac494aef3b306c4fc9efd041f9c4e3017289eee96f04a501e11203"},
		{"UTF-8", "p\u00e4ssw\u00f6rd", "17a579b5125e9cde22551703950b183bace5e50c02bb86ea38f66c2da4d7f70b"},
		{"embedded NUL", "pass\x00word", "0d6cdae11667d1a1dfeeb06cd20bd3112af8241f2916ea9abf0999acbae0916e"},
	} {
		t.Run(test.name, func(t *testing.T) {
			want, err := hex.DecodeString(test.want)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DeriveFromPassword(test.password)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("DeriveFromPassword() = %x, %v; want %x", got, err, want)
			}
			if !bytes.Equal(NewFromPassword(test.password), want) {
				t.Fatal("legacy constructor produced a different key")
			}
			if !bytes.Equal(got.GetEncKey(), want[:16]) || !bytes.Equal(got.GetMacKey(), want[16:]) {
				t.Fatal("authentication key parts differ from the reference")
			}
		})
	}
}

func TestPasswordDerivationFIPSOnly(t *testing.T) {
	const helper = "YUBIHSM_TEST_FIPS_DERIVATION"
	if os.Getenv(helper) == "1" {
		key, err := DeriveFromPassword("password")
		if key != nil || err == nil || !strings.Contains(err.Error(), "FIPS 140-only") {
			t.Fatalf("expected explicit policy rejection, got key length %d, error %v", len(key), err)
		}
		defer func() {
			if recover() == nil {
				t.Error("legacy constructor did not panic on unsupported policy")
			}
		}()
		NewFromPassword("password")
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, "-test.run=^TestPasswordDerivationFIPSOnly$")
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GODEBUG=") && !strings.HasPrefix(entry, helper+"=") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, "GODEBUG=fips140=only", helper+"=1")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("FIPS-only subprocess: %v\n%s", err, output)
	}
}
