package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/float64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/float64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/lucavb/terraform-provider-netgear-plus/internal/client/gs308epp"
)

type poeConfigResource struct {
	data *providerData
}

type poeConfigResourceModel struct {
	ID    types.String         `tfsdk:"id"`
	Ports []poeConfigPortModel `tfsdk:"ports"`
}

type poeConfigPortModel struct {
	Port           types.Int64   `tfsdk:"port"`
	Enabled        types.Bool    `tfsdk:"enabled"`
	Priority       types.String  `tfsdk:"priority"`
	PowerMode      types.String  `tfsdk:"power_mode"`
	PowerLimitType types.String  `tfsdk:"power_limit_type"`
	PowerLimit     types.Float64 `tfsdk:"power_limit"`
	DetectionType  types.String  `tfsdk:"detection_type"`
}

// NewPoEConfigResource returns the authoritative per-port PoE configuration resource.
func NewPoEConfigResource() resource.Resource {
	return &poeConfigResource{}
}

func (r *poeConfigResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_poe_config"
}

func (r *poeConfigResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		Description: "Authoritative per-port PoE configuration for all 8 ports of a PoE-capable switch (gs308epp). Destroy removes Terraform state only without disabling PoE power on the switch.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:    true,
				Description: "Stable switch identifier (gs308epp@<host>).",
			},
		},
		Blocks: map[string]rschema.Block{
			"ports": rschema.ListNestedBlock{
				Description: "Complete authoritative per-port PoE configuration. Exactly 8 entries, ports 1-8.",
				Validators: []validator.List{
					listvalidator.SizeBetween(portConfigPortCount, portConfigPortCount),
				},
				NestedObject: rschema.NestedBlockObject{
					Attributes: map[string]rschema.Attribute{
						"port": rschema.Int64Attribute{
							Required:    true,
							Description: "Physical port number, 1-8.",
							Validators: []validator.Int64{
								int64validator.Between(1, portConfigPortCount),
							},
						},
						"enabled": rschema.BoolAttribute{
							Optional:    true,
							Computed:    true,
							Default:     booldefault.StaticBool(true),
							Description: "PoE admin enable on the port.",
						},
						"priority": rschema.StringAttribute{
							Optional:    true,
							Computed:    true,
							Default:     stringdefault.StaticString("low"),
							Description: "PoE port power priority: `low`, `high`, or `critical`.",
							Validators: []validator.String{
								stringvalidator.OneOf("low", "high", "critical"),
							},
						},
						"power_mode": rschema.StringAttribute{
							Optional:    true,
							Computed:    true,
							Default:     stringdefault.StaticString("802.3at"),
							Description: "PoE power mode: `802.3af`, `legacy`, `pre-802.3at`, or `802.3at`.",
							Validators: []validator.String{
								stringvalidator.OneOf("802.3af", "legacy", "pre-802.3at", "802.3at"),
							},
						},
						"power_limit_type": rschema.StringAttribute{
							Optional:    true,
							Computed:    true,
							Default:     stringdefault.StaticString("user"),
							Description: "PoE power limit mode: `none`, `class`, or `user`.",
							Validators: []validator.String{
								stringvalidator.OneOf("none", "class", "user"),
							},
						},
						"power_limit": rschema.Float64Attribute{
							Optional:    true,
							Computed:    true,
							Default:     float64default.StaticFloat64(30.0),
							Description: "User power limit in Watts (3.0-30.0; 3.0-15.4 when power_mode is `802.3af`).",
							Validators: []validator.Float64{
								float64validator.Between(3.0, 30.0),
							},
						},
						"detection_type": rschema.StringAttribute{
							Optional:    true,
							Computed:    true,
							Default:     stringdefault.StaticString("ieee802"),
							Description: "PD detection type: `ieee802`, `4pt_8023af_legacy`, or `legacy`.",
							Validators: []validator.String{
								stringvalidator.OneOf("ieee802", "4pt_8023af_legacy", "legacy"),
							},
						},
					},
				},
			},
		},
	}
}

func (r *poeConfigResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	data, ok := req.ProviderData.(*providerData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data type", fmt.Sprintf("Expected *providerData, got %T", req.ProviderData))
		return
	}
	r.data = data
}

func (r *poeConfigResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan poeConfigResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.apply(ctx, plan, &resp.State, &resp.Diagnostics)
}

func (r *poeConfigResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var current poeConfigResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.data == nil {
		resp.Diagnostics.AddError("Provider not configured", "Configure the `netgear_plus` provider before reading `netgear_plus_poe_config`.")
		return
	}
	if !r.data.isGS308EPPModel() {
		resp.Diagnostics.AddError("Unsupported model", "`netgear_plus_poe_config` currently supports only `model = \"gs308epp\"`.")
		return
	}

	if err := withSwitchTransport(ctx, r.data, func(transport switchTransport) error {
		poeTransport, ok := transport.(interface {
			ReadPoEConfigs(context.Context) (map[int]gs308epp.PoEPortConfig, error)
		})
		if !ok {
			return fmt.Errorf("transport does not support PoE configuration")
		}
		actual, err := poeTransport.ReadPoEConfigs(ctx)
		if err != nil {
			return operationError("Read PoE configuration failed", err)
		}

		id := current.ID
		if id.IsNull() || id.IsUnknown() || strings.TrimSpace(id.ValueString()) == "" {
			id = types.StringValue(transport.ResourceID())
		}
		state := flattenPoEConfigs(actual, id)
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
		return nil
	}); err != nil {
		addNSDPOperationError(&resp.Diagnostics, err)
	}
}

func (r *poeConfigResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan poeConfigResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.apply(ctx, plan, &resp.State, &resp.Diagnostics)
}

func (r *poeConfigResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"PoE configuration left unchanged on switch",
		"Destroying `netgear_plus_poe_config` removes it from Terraform state only; switch PoE settings are left untouched.",
	)
}

func (r *poeConfigResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *poeConfigResource) apply(ctx context.Context, plan poeConfigResourceModel, target *tfsdk.State, diags *diag.Diagnostics) {
	if r.data == nil {
		diags.AddError("Provider not configured", "Configure the `netgear_plus` provider before applying `netgear_plus_poe_config`.")
		return
	}
	if !r.data.isGS308EPPModel() {
		diags.AddError("Unsupported model", "`netgear_plus_poe_config` currently supports only `model = \"gs308epp\"`.")
		return
	}

	desired, err := expandPoEConfigs(plan)
	if err != nil {
		diags.AddError("Invalid PoE configuration", err.Error())
		return
	}

	if err := withSwitchTransport(ctx, r.data, func(transport switchTransport) error {
		poeTransport, ok := transport.(interface {
			ReadPoEConfigs(context.Context) (map[int]gs308epp.PoEPortConfig, error)
			ApplyPoEConfigs(context.Context, map[int]gs308epp.PoEPortConfig) error
		})
		if !ok {
			return fmt.Errorf("transport does not support PoE configuration")
		}
		if err := poeTransport.ApplyPoEConfigs(ctx, desired); err != nil {
			return operationError("Apply PoE configuration failed", err)
		}
		verified, err := poeTransport.ReadPoEConfigs(ctx)
		if err != nil {
			return operationError("Read back PoE configuration failed", err)
		}
		nextState := flattenPoEConfigs(verified, types.StringValue(transport.ResourceID()))
		diags.Append(target.Set(ctx, &nextState)...)
		return nil
	}); err != nil {
		addNSDPOperationError(diags, err)
	}
}

func expandPoEConfigs(plan poeConfigResourceModel) (map[int]gs308epp.PoEPortConfig, error) {
	if len(plan.Ports) != portConfigPortCount {
		return nil, fmt.Errorf("expected %d port entries, got %d", portConfigPortCount, len(plan.Ports))
	}
	out := make(map[int]gs308epp.PoEPortConfig, portConfigPortCount)
	for _, p := range plan.Ports {
		port := int(p.Port.ValueInt64())
		if port < 1 || port > portConfigPortCount {
			return nil, fmt.Errorf("invalid port %d", port)
		}
		if _, dup := out[port]; dup {
			return nil, fmt.Errorf("duplicate port %d", port)
		}
		mode := p.PowerMode.ValueString()
		limitType := p.PowerLimitType.ValueString()
		limit := p.PowerLimit.ValueFloat64()
		if limitType == "user" && mode == "802.3af" && (limit < 3.0 || limit > 15.4) {
			return nil, fmt.Errorf("port %d: power_limit %.1f out of 802.3af range (3.0-15.4)", port, limit)
		}
		out[port] = gs308epp.PoEPortConfig{
			Port:           port,
			Enabled:        p.Enabled.ValueBool(),
			Priority:       p.Priority.ValueString(),
			PowerMode:      mode,
			PowerLimitType: limitType,
			PowerLimit:     limit,
			DetectionType:  p.DetectionType.ValueString(),
		}
	}
	return out, nil
}

func flattenPoEConfigs(in map[int]gs308epp.PoEPortConfig, id types.String) poeConfigResourceModel {
	ports := make([]poeConfigPortModel, 0, portConfigPortCount)
	for port := 1; port <= portConfigPortCount; port++ {
		cfg := in[port]
		ports = append(ports, poeConfigPortModel{
			Port:           types.Int64Value(int64(port)),
			Enabled:        types.BoolValue(cfg.Enabled),
			Priority:       types.StringValue(cfg.Priority),
			PowerMode:      types.StringValue(cfg.PowerMode),
			PowerLimitType: types.StringValue(cfg.PowerLimitType),
			PowerLimit:     types.Float64Value(cfg.PowerLimit),
			DetectionType:  types.StringValue(cfg.DetectionType),
		})
	}
	return poeConfigResourceModel{
		ID:    id,
		Ports: ports,
	}
}
