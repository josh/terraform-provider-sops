package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

func agePQKeygenFileContent() string {
	return fmt.Sprintf("# created: 2026-12-02T00:00:00Z\n# public key: %s\n%s\n", testAgePQPublicKey, testAgePQSecretKey)
}

// isolateAmbientAgeKeys hides any age identities the developer's environment
// would otherwise hand to sops, so a test can assert that a key does not
// decrypt.
func isolateAmbientAgeKeys(t *testing.T) {
	t.Helper()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	for _, name := range []string{
		"SOPS_AGE_KEY",
		"SOPS_AGE_KEY_FILE",
		"SOPS_AGE_KEY_CMD",
		"SOPS_AGE_SSH_PRIVATE_KEY_FILE",
		"SOPS_AGE_SSH_PRIVATE_KEY_CMD",
	} {
		// t.Setenv registers the restore; the variable itself must be absent.
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAccEncryptResource_PostQuantumRecipient(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccEncryptResourcePreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
provider "sops" {
  age_identity_value = %q
}

resource "sops_encrypt" "test" {
  input = {
    secret = "pq-resource-value"
  }
  age_recipients = [%q]
}

data "sops_decrypt" "test" {
  input      = sops_encrypt.test.output
  input_type = "json"
}
`, testAgePQSecretKey, testAgePQPublicKey),
				Check: resource.ComposeAggregateTestCheckFunc(
					testAccCheckEncryptedOutputUsesCorrectAge("sops_encrypt.test", testAgePQPublicKey),
					testAccCheckFieldIsEncrypted("sops_encrypt.test", "secret"),
					resource.TestCheckResourceAttr("data.sops_decrypt.test", "output.secret", "pq-resource-value"),
				),
			},
		},
	})
}

func TestAccEncryptDataSource_PostQuantumRecipient(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccDecryptPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
provider "sops" {
  age_identity_value = %q
}

data "sops_encrypt" "test" {
  input = {
    secret = "pq-data-source-value"
  }
  age_recipients = [%q]
  output_type    = "yaml"
}

data "sops_decrypt" "test" {
  input      = data.sops_encrypt.test.output
  input_type = "yaml"
}
`, testAgePQSecretKey, testAgePQPublicKey),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrWith("data.sops_encrypt.test", "output", func(output string) error {
						if !bytes.Contains([]byte(output), []byte(testAgePQPublicKey)) {
							return fmt.Errorf("encrypted YAML does not record the post-quantum recipient")
						}
						return nil
					}),
					resource.TestCheckResourceAttr("data.sops_decrypt.test", "output.secret", "pq-data-source-value"),
				),
			},
		},
	})
}

func TestAccDecryptEphemeralResource_PostQuantumIdentity(t *testing.T) {
	resource.Test(t, resource.TestCase{
		TerraformVersionChecks: []tfversion.TerraformVersionCheck{
			tfversion.SkipBelow(tfversion.Version1_10_0),
		},
		PreCheck:                 func() { testAccDecryptEphemeralPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactoriesWithEcho,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
provider "sops" {
  age_identity_value = %q
}

data "sops_encrypt" "source" {
  input = {
    secret = "pq-ephemeral-value"
  }
  age_recipients = [%q]
}

ephemeral "sops_decrypt" "test" {
  input      = data.sops_encrypt.source.output
  input_type = "json"
}

provider "echo" {
  data = ephemeral.sops_decrypt.test.output
}

resource "echo" "test" {}
`, testAgePQSecretKey, testAgePQPublicKey),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(
						"echo.test",
						tfjsonpath.New("data").AtMapKey("secret"),
						knownvalue.StringExact("pq-ephemeral-value"),
					),
				},
			},
		},
	})
}

func TestAccDecrypt_PostQuantumIdentityPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// The file age-keygen v1.4.0 writes by default.
	if err := os.WriteFile(filepath.Join(home, "keys.txt"), []byte(agePQKeygenFileContent()), 0o600); err != nil {
		t.Fatal(err)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccDecryptPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
provider "sops" {
  age_identity_path = "~/keys.txt"
}

data "sops_encrypt" "test" {
  input = {
    secret = "pq-identity-path-value"
  }
  age_recipients = [%q]
}

data "sops_decrypt" "test" {
  input      = data.sops_encrypt.test.output
  input_type = "json"
}
`, testAgePQPublicKey),
				Check: resource.TestCheckResourceAttr(
					"data.sops_decrypt.test", "output.secret", "pq-identity-path-value",
				),
			},
		},
	})
}

// age itself refuses to mix post-quantum and classic recipients in one file.
// SOPS wraps the data key once per recipient, so a mixed list must keep
// working, and either kind of identity must decrypt on its own.
func TestAccEncrypt_MixedClassicAndPostQuantumRecipients(t *testing.T) {
	isolateAmbientAgeKeys(t)

	encrypted, err := encryptWithSops(t.Context(), map[string]interface{}{"secret": "mixed-value"}, SopsEncryptOptions{
		AgeRecipients: []string{testAgePublicKey, testAgePQPublicKey},
	})
	if err != nil {
		t.Fatalf("failed to encrypt to mixed recipients: %s", err)
	}

	for name, identity := range map[string]string{
		"classic":      testAgeSecretKey,
		"post-quantum": testAgePQSecretKey,
	} {
		decrypted, err := decryptWithSops(t.Context(), encrypted, SopsDecryptOptions{
			AgeIdentityValue: identity,
			InputType:        "json",
		})
		if err != nil {
			t.Errorf("%s identity failed to decrypt: %s", name, err)
			continue
		}
		if !bytes.Contains(decrypted, []byte("mixed-value")) {
			t.Errorf("%s identity decrypted to %q, want it to contain %q", name, decrypted, "mixed-value")
		}
	}

	if _, err := decryptWithSops(t.Context(), encrypted, SopsDecryptOptions{
		AgeIdentityValue: testAgeSecretKey2,
		InputType:        "json",
	}); err == nil {
		t.Error("an identity outside the recipient list decrypted the file")
	}
}

func TestAccDecrypt_KeyFileWithClassicAndPostQuantumIdentities(t *testing.T) {
	isolateAmbientAgeKeys(t)

	keyFile := filepath.Join(t.TempDir(), "keys.txt")
	if err := os.WriteFile(keyFile, []byte(ageKeygenFileContent()+agePQKeygenFileContent()), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, recipient := range map[string]string{
		"classic":      testAgePublicKey,
		"post-quantum": testAgePQPublicKey,
	} {
		encrypted, err := encryptWithSops(t.Context(), map[string]interface{}{"secret": name + "-value"}, SopsEncryptOptions{
			AgeRecipients: []string{recipient},
		})
		if err != nil {
			t.Errorf("failed to encrypt to the %s recipient: %s", name, err)
			continue
		}

		decrypted, err := decryptWithSops(t.Context(), encrypted, SopsDecryptOptions{
			AgeIdentityPath: keyFile,
			InputType:       "json",
		})
		if err != nil {
			t.Errorf("mixed key file failed to decrypt the %s file: %s", name, err)
			continue
		}
		if !bytes.Contains(decrypted, []byte(name+"-value")) {
			t.Errorf("%s file decrypted to %q", name, decrypted)
		}
	}
}
