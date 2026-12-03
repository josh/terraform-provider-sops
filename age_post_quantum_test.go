package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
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

func TestParseAgeIdentity(t *testing.T) {
	tests := []struct {
		name          string
		input         string
		wantPrivate   string
		wantPublic    string
		wantErrSubstr string
	}{
		{
			name:        "classic identity",
			input:       testAgeSecretKey,
			wantPrivate: testAgeSecretKey,
			wantPublic:  testAgePublicKey,
		},
		{
			name:        "post-quantum identity",
			input:       testAgePQSecretKey,
			wantPrivate: testAgePQSecretKey,
			wantPublic:  testAgePQPublicKey,
		},
		{
			name:        "post-quantum identity with surrounding whitespace",
			input:       "  " + testAgePQSecretKey + "\r\n",
			wantPrivate: testAgePQSecretKey,
			wantPublic:  testAgePQPublicKey,
		},
		{
			name:        "classic age-keygen file",
			input:       ageKeygenFileContent(),
			wantPrivate: testAgeSecretKey,
			wantPublic:  testAgePublicKey,
		},
		{
			name:        "post-quantum age-keygen file",
			input:       agePQKeygenFileContent(),
			wantPrivate: testAgePQSecretKey,
			wantPublic:  testAgePQPublicKey,
		},
		{
			name:          "classic and post-quantum identities together",
			input:         ageKeygenFileContent() + agePQKeygenFileContent(),
			wantErrSubstr: "multiple age identities",
		},
		{
			name:          "truncated post-quantum identity",
			input:         testAgePQSecretKey[:len(testAgePQSecretKey)-4],
			wantErrSubstr: "failed to parse age private key",
		},
		{
			name:          "post-quantum recipient instead of identity",
			input:         testAgePQPublicKey,
			wantErrSubstr: "failed to parse age private key",
		},
		{
			name:          "plugin identity",
			input:         testAgePluginIdentity,
			wantErrSubstr: "plugin identities are not supported",
		},
		{
			name:          "comments only",
			input:         "# created: 2026-12-02T00:00:00Z\n",
			wantErrSubstr: "no age private key found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseAgeIdentity(tt.input)

			if tt.wantErrSubstr != "" {
				if err == nil {
					t.Fatalf("expected an error containing %q, got none", tt.wantErrSubstr)
				}
				if !strings.Contains(err.Error(), tt.wantErrSubstr) {
					t.Fatalf("error %q does not contain %q", err, tt.wantErrSubstr)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if got.PrivateKey != tt.wantPrivate {
				t.Errorf("private key = %q, want %q", got.PrivateKey, tt.wantPrivate)
			}
			if got.PublicKey != tt.wantPublic {
				t.Errorf("public key = %q, want %q", got.PublicKey, tt.wantPublic)
			}
		})
	}
}

func TestAccAgePublicKeyDataSource_PostQuantumIdentity(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
data "sops_age_public_key" "test" {
  private_key = %q
}
`, testAgePQSecretKey),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(
						"data.sops_age_public_key.test",
						tfjsonpath.New("public_key"),
						knownvalue.StringExact(testAgePQPublicKey),
					),
				},
			},
			{
				Config: fmt.Sprintf(`
data "sops_age_public_key" "test" {
  private_key = %q
}
`, agePQKeygenFileContent()),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(
						"data.sops_age_public_key.test",
						tfjsonpath.New("public_key"),
						knownvalue.StringExact(testAgePQPublicKey),
					),
				},
			},
		},
	})
}

func TestAccAgePublicKeyResource_PostQuantumIdentity(t *testing.T) {
	resource.Test(t, resource.TestCase{
		TerraformVersionChecks: []tfversion.TerraformVersionCheck{
			tfversion.SkipBelow(tfversion.Version1_11_0),
		},
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
resource "sops_age_public_key" "test" {
  private_key_wo = %q
}

resource "sops_encrypt" "test" {
  input = {
    secret = "pq-derived-recipient"
  }
  age_recipients = [sops_age_public_key.test.public_key]
}
`, testAgePQSecretKey),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(
						"sops_age_public_key.test",
						tfjsonpath.New("public_key"),
						knownvalue.StringExact(testAgePQPublicKey),
					),
				},
				Check: testAccCheckEncryptedOutputUsesCorrectAge("sops_encrypt.test", testAgePQPublicKey),
			},
		},
	})
}

func TestAccAgePrivateKeyResource_ImportPostQuantumKey(t *testing.T) {
	for name, importID := range map[string]string{
		"bare identity": testAgePQSecretKey,
		"keygen file":   agePQKeygenFileContent(),
	} {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testAccPreCheck(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				Steps: []resource.TestStep{
					{
						Config: `resource "sops_age_private_key" "test" {}`,
					},
					{
						Config:        `resource "sops_age_private_key" "test" {}`,
						ResourceName:  "sops_age_private_key.test",
						ImportState:   true,
						ImportStateId: importID,
						ImportStateCheck: func(states []*terraform.InstanceState) error {
							if len(states) != 1 {
								return fmt.Errorf("expected 1 imported instance, got %d", len(states))
							}
							if got := states[0].Attributes["private_key"]; got != testAgePQSecretKey {
								return fmt.Errorf("imported private_key = %q, want the post-quantum test identity", got)
							}
							if got := states[0].Attributes["public_key"]; got != testAgePQPublicKey {
								return fmt.Errorf("imported public_key = %q, want the post-quantum test recipient", got)
							}
							return nil
						},
					},
				},
			})
		})
	}
}
