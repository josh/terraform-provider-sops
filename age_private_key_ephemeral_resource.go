package main

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ ephemeral.EphemeralResource = &AgePrivateKeyEphemeralResource{}

func NewAgePrivateKeyEphemeralResource() ephemeral.EphemeralResource {
	return &AgePrivateKeyEphemeralResource{}
}

type AgePrivateKeyEphemeralResource struct{}

type AgePrivateKeyEphemeralResourceModel struct {
	PostQuantum types.Bool   `tfsdk:"post_quantum"`
	PrivateKey  types.String `tfsdk:"private_key"`
	PublicKey   types.String `tfsdk:"public_key"`
}

func (r *AgePrivateKeyEphemeralResource) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_age_private_key"
}

func (r *AgePrivateKeyEphemeralResource) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Generates an age key pair, post-quantum (hybrid ML-KEM-768 + X25519) by default, without storing it in Terraform state. A new key pair is generated on every plan and apply, so the private key must be written to a write-only argument of a managed resource in the same configuration to be retained. To persist only the public key in state, pass the private key to the `sops_age_public_key` resource's write-only `private_key_wo` argument. Requires Terraform 1.10 or later; the `sops_age_public_key` and write-only-argument flow requires Terraform 1.11 or later.",

		Attributes: map[string]schema.Attribute{
			"post_quantum": schema.BoolAttribute{
				MarkdownDescription: "Whether to generate a post-quantum key pair. Defaults to `true`; set `false` to generate a classic X25519 key, which age no longer considers safe for long-term confidentiality. " + agePostQuantumRequirements,
				Optional:            true,
				Computed:            true,
			},
			"private_key": schema.StringAttribute{
				MarkdownDescription: "Generated age private key (identity) in `AGE-SECRET-KEY-PQ-1...` format, or `AGE-SECRET-KEY-1...` for a classic key.",
				Computed:            true,
				Sensitive:           true,
			},
			"public_key": schema.StringAttribute{
				MarkdownDescription: "Corresponding age public key (recipient) in `age1pq1...` format, or `age1...` for a classic key.",
				Computed:            true,
			},
		},
	}
}

func (r *AgePrivateKeyEphemeralResource) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var config AgePrivateKeyEphemeralResourceModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	postQuantum := true
	if !config.PostQuantum.IsNull() && !config.PostQuantum.IsUnknown() {
		postQuantum = config.PostQuantum.ValueBool()
	}

	keyPair, err := generateAgeKeyPair(postQuantum)
	if err != nil {
		resp.Diagnostics.AddError(
			"Age Key Generation Failed",
			fmt.Sprintf("Failed to generate age key pair: %s", err),
		)
		return
	}

	data := AgePrivateKeyEphemeralResourceModel{
		PostQuantum: types.BoolValue(keyPair.PostQuantum),
		PrivateKey:  types.StringValue(keyPair.PrivateKey),
		PublicKey:   types.StringValue(keyPair.PublicKey),
	}

	resp.Diagnostics.Append(resp.Result.Set(ctx, &data)...)
}
