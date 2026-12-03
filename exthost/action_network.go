// Copyright 2025 steadybit GmbH. All rights reserved.

package exthost

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/steadybit/action-kit/go/action_kit_api/v2"
	"github.com/steadybit/action-kit/go/action_kit_commons/network"
	"github.com/steadybit/action-kit/go/action_kit_commons/network/dnsresolve"
	"github.com/steadybit/action-kit/go/action_kit_commons/network/netfault"
	"github.com/steadybit/action-kit/go/action_kit_commons/ociruntime"
	"github.com/steadybit/action-kit/go/action_kit_sdk"
	"github.com/steadybit/extension-host/config"
	extension_kit "github.com/steadybit/extension-kit"
	"github.com/steadybit/extension-kit/extutil"
)

type networkOptsProvider func(ctx context.Context, sidecar netfault.SidecarOpts, request action_kit_api.PrepareActionRequestBody) (netfault.Opts, action_kit_api.Messages, error)

type networkOptsDecoder func(data json.RawMessage) (netfault.Opts, error)

type networkAction struct {
	ociRuntime   ociruntime.OciRuntime
	description  action_kit_api.ActionDescription
	optsProvider networkOptsProvider
	optsDecoder  networkOptsDecoder
}

type NetworkActionState struct {
	ExecutionId uuid.UUID
	NetworkOpts json.RawMessage
	Sidecar     netfault.SidecarOpts
	// QdiscSnapshot holds the pre-attack qdisc tree captured by netfault.Apply.
	// It travels through the action_kit_sdk per-execution state so Stop can
	// hand it back to netfault.Revert and restore the original (cloud-tuned)
	// root after the attack tree is torn down. Empty when strict-mode is on,
	// the attack doesn't touch a tc root, or the capture itself errored.
	QdiscSnapshot netfault.QdiscSnapshot
}

// Make sure networkAction implements all required interfaces
var _ action_kit_sdk.Action[NetworkActionState] = (*networkAction)(nil)
var _ action_kit_sdk.ActionWithStop[NetworkActionState] = (*networkAction)(nil)

var commonNetworkParameters = []action_kit_api.ActionParameter{
	{
		Name:         "duration",
		Label:        "Duration",
		Description:  new("How long should the network be affected?"),
		Type:         action_kit_api.ActionParameterTypeDuration,
		DefaultValue: new("30s"),
		Required:     new(true),
		Order:        new(0),
	},
	{
		Name:         "hostname",
		Label:        "Include Hostnames",
		Description:  new("Restrict to/from which hosts the traffic is affected."),
		Type:         action_kit_api.ActionParameterTypeStringArray,
		DefaultValue: new(""),
		Advanced:     new(true),
		Group:        new(groupTrafficFilter),
		Order:        new(101),
	},
	{
		Name:         "ip",
		Label:        "Include IPs/CIDRs",
		Description:  new("Restrict to/from which IP addresses or blocks the traffic is affected."),
		Type:         action_kit_api.ActionParameterTypeStringArray,
		DefaultValue: new(""),
		Advanced:     new(true),
		Group:        new(groupTrafficFilter),
		Order:        new(102),
	},
	{
		Name:         "port",
		Label:        "Include Ports",
		Description:  new("Restrict to/from which ports the traffic is affected."),
		Type:         action_kit_api.ActionParameterTypeStringArray,
		DefaultValue: new(""),
		Advanced:     new(true),
		Group:        new(groupTrafficFilter),
		Order:        new(103),
	},
	{
		Name:        "excludeHostname",
		Label:       "Exclude Hostnames",
		Description: new("Exclude traffic to/from these hosts from being affected. Excludes always take precedence over the include restrictions above (hostnames, IPs/CIDRs, ports)."),
		Type:        action_kit_api.ActionParameterTypeStringArray,
		Required:    new(false),
		Advanced:    new(true),
		Group:       new(groupTrafficFilter),
		Order:       new(104),
	},
	{
		Name:        "excludeIp",
		Label:       "Exclude IPs/CIDRs",
		Description: new("Exclude traffic to/from these IP addresses or CIDR blocks from being affected. Excludes always take precedence over the include restrictions above (hostnames, IPs/CIDRs, ports), e.g. affect all traffic except 10.0.0.0/8."),
		Type:        action_kit_api.ActionParameterTypeStringArray,
		Required:    new(false),
		Advanced:    new(true),
		Group:       new(groupTrafficFilter),
		Order:       new(105),
	},
	{
		Name:        "excludePort",
		Label:       "Exclude Ports",
		Description: new("Exclude traffic to/from these ports or port ranges (e.g. 22 or 8000-8100) from being affected, whatever the address. Excludes always take precedence over the include restrictions above (hostnames, IPs/CIDRs, ports), e.g. affect all traffic except SSH on port 22. Prefer port ranges over long lists of single ports: every entry adds network rules, and too many make the attack fail. Ranges within 32768-60999 also spare outgoing connections whose local port falls into them."),
		Type:        action_kit_api.ActionParameterTypeStringArray,
		Required:    new(false),
		Advanced:    new(true),
		Group:       new(groupTrafficFilter),
		Order:       new(106),
	},
}

func (a *networkAction) NewEmptyState() NetworkActionState {
	return NetworkActionState{}
}

func (a *networkAction) Describe() action_kit_api.ActionDescription {
	return a.description
}

func (a *networkAction) Prepare(ctx context.Context, state *NetworkActionState, request action_kit_api.PrepareActionRequestBody) (*action_kit_api.PrepareResult, error) {
	_, err := CheckTargetHostname(request.Target.Attributes)
	if err != nil {
		return nil, err
	}

	initProcess, err := ociruntime.ReadLinuxProcessInfo(ctx, 1, specs.NetworkNamespace)
	if err != nil {
		return nil, extension_kit.ToError("Failed to read root process infos.", err)
	}

	state.Sidecar = netfault.SidecarOpts{
		TargetProcess: initProcess,
		Id:            fmt.Sprintf("%s-host", request.ExecutionId.String()[24:]),
	}
	state.ExecutionId = request.ExecutionId

	opts, messages, err := a.optsProvider(ctx, state.Sidecar, request)
	if err != nil {
		return nil, extension_kit.WrapError(err)
	}

	if err := netfault.PreflightCheck(ctx, runner(a.ociRuntime, state.Sidecar), opts); err != nil {
		return nil, extension_kit.ToError("Cannot start network attack.", err)
	}

	rawOpts, err := json.Marshal(opts)
	if err != nil {
		return nil, extension_kit.ToError("Failed to serialize network settings.", err)
	}

	state.NetworkOpts = rawOpts

	return &action_kit_api.PrepareResult{Messages: &messages}, nil
}

func (a *networkAction) Start(ctx context.Context, state *NetworkActionState) (*action_kit_api.StartResult, error) {
	opts, err := a.optsDecoder(state.NetworkOpts)
	if err != nil {
		return nil, extension_kit.ToError("Failed to deserialize network settings.", err)
	}

	result := action_kit_api.StartResult{Messages: &action_kit_api.Messages{
		{
			Level:   extutil.Ptr(action_kit_api.Info),
			Message: opts.String(),
		},
	}}

	snap, err := netfault.Apply(ctx, runner(a.ociRuntime, state.Sidecar), opts)
	state.QdiscSnapshot = snap
	if err != nil {
		var toomany *netfault.ErrTooManyTcCommands
		if errors.As(err, &toomany) {
			result.Messages = new(append(*result.Messages, action_kit_api.Message{
				Level:   extutil.Ptr(action_kit_api.Error),
				Message: fmt.Sprintf("Too many tc commands (%d) generated. This happens when too many excludes for steadybit agent and extensions are needed. Please configure a more specific attack by adding ports, and/or CIDRs to the parameters.", toomany.Count),
			}))
			return &result, nil
		}
		return &result, extension_kit.ToError("Failed to apply network settings.", err)
	}

	return &result, nil
}

func (a *networkAction) Stop(ctx context.Context, state *NetworkActionState) (*action_kit_api.StopResult, error) {
	opts, err := a.optsDecoder(state.NetworkOpts)
	if err != nil {
		return nil, extension_kit.ToError("Failed to deserialize network settings.", err)
	}

	if err := netfault.Revert(ctx, runner(a.ociRuntime, state.Sidecar), opts, state.QdiscSnapshot); err != nil {
		return nil, extension_kit.ToError("Failed to revert network settings.", err)
	}

	return nil, nil
}

func runner(r ociruntime.OciRuntime, sidecar netfault.SidecarOpts) netfault.CommandRunner {
	if config.Config.DisableRunc {
		return netfault.NewProcessRunner()
	}
	return netfault.NewRuncRunner(r, sidecar)
}

func parsePortRanges(raw []string) ([]network.PortRange, error) {
	if raw == nil {
		return nil, nil
	}

	var ranges []network.PortRange

	for _, r := range raw {
		if len(r) == 0 {
			continue
		}
		parsed, err := network.ParsePortRange(r)
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, parsed)
	}

	return ranges, nil
}

func dnsResolver(r ociruntime.OciRuntime, sidecar netfault.SidecarOpts) dnsresolve.Resolver {
	if config.Config.DisableRunc {
		return dnsresolve.NewDig()
	}
	return dnsresolve.NewDigRunc(r, sidecar.TargetProcess)
}

// parseExcludePorts parses the Exclude Ports parameter. Overlapping and adjacent ranges are merged, which keeps the
// number of network rules down, and ports adding up to every port are rejected, as the attack would do nothing.
func parseExcludePorts(raw []string) ([]network.PortRange, error) {
	var ranges []network.PortRange
	for _, r := range raw {
		// Only the whitespace around the entry and around the "-" is dropped: removing all of it would glue two ports
		// entered in one field, e.g. "22 80", into another port.
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if from, to, ok := strings.Cut(r, "-"); ok {
			r = strings.TrimSpace(from) + "-" + strings.TrimSpace(to)
		}
		parsed, err := network.ParsePortRange(r)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude port: %w", err)
		}
		ranges = append(ranges, parsed)
	}

	ranges = mergePortRanges(ranges)
	for _, r := range ranges {
		if r.From <= network.PortRangeAny.From && r.To >= network.PortRangeAny.To {
			return nil, errors.New("excluding all ports would spare all traffic from the attack, exclude specific ports or port ranges instead")
		}
	}
	return ranges, nil
}

// mergePortRanges sorts the ranges and merges the overlapping and adjacent ones.
func mergePortRanges(ranges []network.PortRange) []network.PortRange {
	ranges = slices.Clone(ranges)
	slices.SortFunc(ranges, func(a, b network.PortRange) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})
	var merged []network.PortRange
	for _, r := range ranges {
		if n := len(merged); n > 0 && (merged[n-1].Overlap(r) || merged[n-1].IsNeighbor(r)) {
			merged[n-1] = merged[n-1].Merge(r)
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

func mapToNetworkFilter(ctx context.Context, r ociruntime.OciRuntime, sidecar netfault.SidecarOpts, actionConfig map[string]any, restrictedEndpoints []action_kit_api.RestrictedEndpoint) (netfault.Filter, action_kit_api.Messages, error) {
	includeCidrs, unresolved := network.ParseCIDRs(append(
		extutil.ToStringArray(actionConfig["ip"]),
		extutil.ToStringArray(actionConfig["hostname"])...,
	))

	resolved, err := dnsResolver(r, sidecar).Resolve(ctx, unresolved...)
	if err != nil {
		return netfault.Filter{}, nil, err
	}
	includeCidrs = append(includeCidrs, network.IpsToNets(resolved)...)

	//if no hostname/ip specified we affect all ips
	if len(includeCidrs) == 0 {
		includeCidrs = network.NetAny
	}

	portRanges, err := parsePortRanges(extutil.ToStringArray(actionConfig["port"]))
	if err != nil {
		return netfault.Filter{}, nil, err
	}
	if len(portRanges) == 0 {
		//if no hostname/ip specified we affect all ports
		portRanges = []network.PortRange{network.PortRangeAny}
	}

	includes := network.NewNetWithPortRanges(includeCidrs, portRanges...)
	for i := range includes {
		includes[i].Comment = "parameters"
	}

	slices.SortFunc(includes, network.NetWithPortRange.Compare)

	excludes, err := toExcludes(restrictedEndpoints)
	if err != nil {
		return netfault.Filter{}, nil, err
	}

	excludeCidrs, unresolvedExcludes := network.ParseCIDRs(append(
		extutil.ToStringArray(actionConfig["excludeIp"]),
		extutil.ToStringArray(actionConfig["excludeHostname"])...,
	))
	resolvedExcludes, err := dnsResolver(r, sidecar).Resolve(ctx, unresolvedExcludes...)
	if err != nil {
		return netfault.Filter{}, nil, err
	}
	excludeCidrs = append(excludeCidrs, network.IpsToNets(resolvedExcludes)...)

	userExcludes := network.NewNetWithPortRanges(excludeCidrs, network.PortRangeAny)
	for i := range userExcludes {
		userExcludes[i].Comment = "parameters"
	}
	excludes = append(excludes, userExcludes...)

	excludePortRanges, err := parseExcludePorts(extutil.ToStringArray(actionConfig["excludePort"]))
	if err != nil {
		return netfault.Filter{}, nil, err
	}
	// An excluded port is spared on every address.
	portExcludes := network.NewNetWithPortRanges(network.NetAny, excludePortRanges...)
	for i := range portExcludes {
		portExcludes[i].Comment = "parameters"
	}
	excludes = append(excludes, portExcludes...)

	excludes = append(excludes, network.ComputeExcludesForOwnIpAndPorts(config.Config.Port, config.Config.HealthPort)...)

	slices.SortFunc(excludes, network.NetWithPortRange.Compare)

	var messages []action_kit_api.Message
	excludes, condensed := condenseExcludes(excludes)
	if condensed {
		messages = append(messages, action_kit_api.Message{
			Level: extutil.Ptr(action_kit_api.Warn),
			Message: "Some excludes (to protect agent and extensions) were aggregated to reduce the number of tc commands necessary." +
				"This may lead to less specific exclude rules, some traffic might not be affected, as expected. " +
				"You can avoid this by configuring a more specific attack (e.g. by specifying ports or CIDRs).",
		})
	}

	return netfault.Filter{Include: includes, Exclude: excludes}, messages, nil
}

func condenseExcludes(excludes []network.NetWithPortRange) ([]network.NetWithPortRange, bool) {
	l := len(excludes)
	excludes = netfault.CondenseNetWithPortRange(excludes, 500)
	return excludes, l != len(excludes)
}

func toExcludes(restrictedEndpoints []action_kit_api.RestrictedEndpoint) ([]network.NetWithPortRange, error) {
	var excludes []network.NetWithPortRange

	for _, restrictedEndpoint := range restrictedEndpoints {
		_, cidr, err := net.ParseCIDR(restrictedEndpoint.Cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %s: %w", restrictedEndpoint.Cidr, err)
		}

		nwps := network.NewNetWithPortRanges([]net.IPNet{*cidr}, network.PortRange{From: uint16(restrictedEndpoint.PortMin), To: uint16(restrictedEndpoint.PortMax)})
		for i := range nwps {
			var sb strings.Builder
			if restrictedEndpoint.Name != "" {
				sb.WriteString(restrictedEndpoint.Name)
				sb.WriteString(" ")
			}
			if restrictedEndpoint.Url != "" {
				sb.WriteString(restrictedEndpoint.Url)
			}
			nwps[i].Comment = strings.TrimSpace(sb.String())
		}

		excludes = append(excludes, nwps...)
	}
	return excludes, nil
}

func mapToExecutionContext(request action_kit_api.PrepareActionRequestBody) netfault.ExecutionContext {
	eCtx := netfault.ExecutionContext{}
	if request.ExecutionContext == nil {
		return eCtx
	}
	if request.ExecutionContext.ExperimentKey != nil {
		eCtx.ExperimentKey = *request.ExecutionContext.ExperimentKey
	}
	if request.ExecutionContext.ExecutionId != nil {
		eCtx.ExperimentExecutionId = *request.ExecutionContext.ExecutionId
	}
	eCtx.TargetExecutionId = request.ExecutionId.String()
	return eCtx
}
