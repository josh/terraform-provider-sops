package main

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ resource.Resource = &AgePrivateKeyResource{}
var _ resource.ResourceWithImportState = &AgePrivateKeyResource{}
var _ resource.ResourceWithUpgradeState = &AgePrivateKeyResource{}

func NewAgePrivateKeyResource() resource.Resource {
	return &AgePrivateKeyResource{}
}

type AgePrivateKeyResource struct{}

type AgePrivateKeyResourceModel struct {
	PostQuantum types.Bool   `tfsdk:"post_quantum"`
	PrivateKey  types.String `tfsdk:"private_key"`
	PublicKey   types.String `tfsdk:"public_key"`
}

// agePrivateKeyResourceModelV0 is the state written before post_quantum
// existed, when every generated key was X25519.
type agePrivateKeyResourceModelV0 struct {
	PrivateKey types.String `tfsdk:"private_key"`
	PublicKey  types.String `tfsdk:"public_key"`
}

func (r *AgePrivateKeyResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_age_private_key"
}

func (r *AgePrivateKeyResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Version: 1,

		MarkdownDescription: "Generates an age key pair, post-quantum (hybrid ML-KEM-768 + X25519) by default. The private key is stored **unencrypted** in the Terraform state; use the `sops_age_private_key` ephemeral resource if the private key should not be persisted. Regenerate the key pair with `terraform apply -replace`. An existing key can be adopted with `terraform import` using the private key as the import ID.",

		Attributes: map[string]schema.Attribute{
			"post_quantum": schema.BoolAttribute{
				MarkdownDescription: "Whether the key pair is post-quantum. New keys default to `true`; set `false` to generate a classic X25519 key, which age no longer considers safe for long-term confidentiality. A key already in state keeps its type until this is set to the other value, which replaces the key pair. " + agePostQuantumRequirements,
				Optional:            true,
				Computed:            true,
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
					boolplanmodifier.RequiresReplace(),
				},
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

func (r *AgePrivateKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan AgePrivateKeyResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Unset in configuration, the plan carries an unknown value: default to
	// a post-quantum key.
	postQuantum := true
	if !plan.PostQuantum.IsNull() && !plan.PostQuantum.IsUnknown() {
		postQuantum = plan.PostQuantum.ValueBool()
	}

	keyPair, err := generateAgeKeyPair(postQuantum)
	if err != nil {
		resp.Diagnostics.AddError(
			"Age Key Generation Failed",
			fmt.Sprintf("Failed to generate age key pair: %s", err),
		)
		return
	}

	data := AgePrivateKeyResourceModel{
		PostQuantum: types.BoolValue(keyPair.PostQuantum),
		PrivateKey:  types.StringValue(keyPair.PrivateKey),
		PublicKey:   types.StringValue(keyPair.PublicKey),
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *AgePrivateKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
}

func (r *AgePrivateKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError(
		"Unexpected Update Call",
		"This resource does not support updates. The key pair can only be regenerated via replacement.",
	)
}

func (r *AgePrivateKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
}

func (r *AgePrivateKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	keyPair, err := parseAgeIdentity(req.ID)
	if err != nil {
		resp.Diagnostics.AddError(
			"Invalid Age Private Key",
			fmt.Sprintf("The import ID must be an age private key in AGE-SECRET-KEY-1... or AGE-SECRET-KEY-PQ-1... format, or age-keygen file content. %s", err),
		)
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("post_quantum"), keyPair.PostQuantum)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("private_key"), keyPair.PrivateKey)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("public_key"), keyPair.PublicKey)...)
}

// UpgradeState records the type of keys generated before post_quantum existed,
// so that upgrading the provider never plans to replace an existing key.
func (r *AgePrivateKeyResource) UpgradeState(ctx context.Context) map[int64]resource.StateUpgrader {
	return map[int64]resource.StateUpgrader{
		0: {
			PriorSchema: &schema.Schema{
				Attributes: map[string]schema.Attribute{
					"private_key": schema.StringAttribute{
						Computed:  true,
						Sensitive: true,
					},
					"public_key": schema.StringAttribute{
						Computed: true,
					},
				},
			},
			StateUpgrader: func(ctx context.Context, req resource.UpgradeStateRequest, resp *resource.UpgradeStateResponse) {
				var prior agePrivateKeyResourceModelV0

				resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
				if resp.Diagnostics.HasError() {
					return
				}

				upgraded := AgePrivateKeyResourceModel{
					PostQuantum: types.BoolValue(isPostQuantumAgeIdentity(prior.PrivateKey.ValueString())),
					PrivateKey:  prior.PrivateKey,
					PublicKey:   prior.PublicKey,
				}

				resp.Diagnostics.Append(resp.State.Set(ctx, &upgraded)...)
			},
		},
	}
}
