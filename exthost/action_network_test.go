// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Steadybit GmbH

package exthost

import (
	"context"
	"testing"

	"github.com/steadybit/action-kit/go/action_kit_api/v2"
	"github.com/steadybit/action-kit/go/action_kit_commons/network"
	"github.com/steadybit/action-kit/go/action_kit_commons/network/netfault"
	"github.com/steadybit/extension-host/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMapToExecutionContextWithoutExecutionContext(t *testing.T) {
	assert.NotPanics(t, func() {
		eCtx := mapToExecutionContext(action_kit_api.PrepareActionRequestBody{})
		assert.Empty(t, eCtx.ExperimentKey)
		assert.Empty(t, eCtx.ExperimentExecutionId)
	})
}

func TestMapToNetworkFilterExcludeIp(t *testing.T) {
	disableRunc := config.Config.DisableRunc
	t.Cleanup(func() { config.Config.DisableRunc = disableRunc })
	config.Config.DisableRunc = true

	tests := []struct {
		name         string
		actionConfig map[string]any
		wantExcluded []string
	}{
		{
			name:         "no excludeIp yields no parameter excludes",
			actionConfig: map[string]any{},
			wantExcluded: nil,
		},
		{
			name: "excludeIp CIDRs and IPs are excluded on all ports",
			actionConfig: map[string]any{
				"excludeIp": []any{"10.0.0.0/8", "192.168.1.1"},
			},
			wantExcluded: []string{"10.0.0.0/8 # parameters", "192.168.1.1/32 # parameters"},
		},
		{
			name: "excludeIp composes with include restrictions",
			actionConfig: map[string]any{
				"ip":        []any{"10.0.0.0/8"},
				"excludeIp": []any{"10.1.0.0/16"},
			},
			wantExcluded: []string{"10.1.0.0/16 # parameters"},
		},
		{
			name: "excludeHostname entries are excluded together with excludeIp",
			actionConfig: map[string]any{
				"excludeIp":       []any{"10.0.0.0/8"},
				"excludeHostname": []any{"192.168.1.1"},
			},
			wantExcluded: []string{"10.0.0.0/8 # parameters", "192.168.1.1/32 # parameters"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, _, err := mapToNetworkFilter(context.Background(), nil, netfault.SidecarOpts{}, tt.actionConfig, nil)
			require.NoError(t, err)

			var parameterExcludes []string
			for _, e := range filter.Exclude {
				if e.Comment == "parameters" {
					assert.Equal(t, network.PortRangeAny, e.PortRange)
					parameterExcludes = append(parameterExcludes, e.String())
				}
			}
			assert.Equal(t, tt.wantExcluded, parameterExcludes)

			for _, i := range filter.Include {
				assert.Equal(t, "parameters", i.Comment)
			}
		})
	}
}

func Test_percentageToProbability(t *testing.T) {
	// 0% must map to never (0.0), not always — the whole point of the fix.
	require.Equal(t, 0.0, percentageToProbability(0))
	require.Equal(t, 0.0, percentageToProbability(int64(0)))
	require.Equal(t, 1.0, percentageToProbability(100))
	require.Equal(t, 0.5, percentageToProbability(50))
	require.Equal(t, 0.25, percentageToProbability(25.0))
	// Numeric strings parse (so an explicit "0" still means never).
	require.Equal(t, 0.0, percentageToProbability("0"))
	require.Equal(t, 0.5, percentageToProbability("50"))
	// Out-of-range clamps; unparseable falls back to the 50% default (not "always").
	require.Equal(t, 1.0, percentageToProbability(150))
	require.Equal(t, 0.0, percentageToProbability(-10))
	require.Equal(t, 0.5, percentageToProbability("nope"))
}

func Test_dependency_hostname_required_and_first(t *testing.T) {
	for _, spec := range []dependencyFaultSpec{latencyFaultSpec, httpAbortFaultSpec, resetFaultSpec} {
		var hostname *action_kit_api.ActionParameter
		for i := range (&dependencyFaultAction{spec: spec}).Describe().Parameters {
			p := (&dependencyFaultAction{spec: spec}).Describe().Parameters[i]
			if p.Name == "hostname" {
				hostname = &p
			}
		}
		require.NotNil(t, hostname, "spec %s missing hostname param", spec.id)
		require.True(t, *hostname.Required, "hostname must be required for %s", spec.id)
		require.Equal(t, 0, *hostname.Order, "hostname must be first (order 0) for %s", spec.id)
	}
}

func Test_dependency_portsHaveNoDefault(t *testing.T) {
	// No default, so an attack intercepts every port unless the user narrows it.
	// Holds with and without a TLS interception CA.
	assertNoDefault := func(t *testing.T) {
		for _, spec := range []dependencyFaultSpec{latencyFaultSpec, httpAbortFaultSpec, resetFaultSpec} {
			for _, p := range (&dependencyFaultAction{spec: spec}).Describe().Parameters {
				if p.Name == "port" {
					require.Nil(t, p.DefaultValue, "%s: Dependency Ports must have no default", spec.id)
				}
			}
		}
	}
	assertNoDefault(t)
	withInterceptCA(t)
	assertNoDefault(t)
}

func TestMapToNetworkFilterExcludePort(t *testing.T) {
	disableRunc := config.Config.DisableRunc
	t.Cleanup(func() { config.Config.DisableRunc = disableRunc })
	config.Config.DisableRunc = true

	tests := []struct {
		name         string
		actionConfig map[string]any
		wantExcluded []string
		wantErr      string
	}{
		{
			name:         "no excludePort yields no port excludes",
			actionConfig: map[string]any{},
			wantExcluded: nil,
		},
		{
			name: "excluded ports and ranges are spared on every address",
			actionConfig: map[string]any{
				"excludePort": []any{"22", "8000-8100", ""},
			},
			wantExcluded: []string{"0.0.0.0/0 22 # parameters", "0.0.0.0/0 8000-8100 # parameters", "::/0 22 # parameters", "::/0 8000-8100 # parameters"},
		},
		{
			name: "excludePort composes with include ports and excludeIp",
			actionConfig: map[string]any{
				"port":        []any{"8000-9000"},
				"excludeIp":   []any{"10.0.0.0/8"},
				"excludePort": []any{"8080"},
			},
			wantExcluded: []string{"0.0.0.0/0 8080 # parameters", "10.0.0.0/8 # parameters", "::/0 8080 # parameters"},
		},
		{
			name: "overlapping, adjacent, duplicate and padded ranges are merged",
			actionConfig: map[string]any{
				"excludePort": []any{"8050-8200", "8000-8100", "8201", "22", " 22 ", "9000 - 9001"},
			},
			wantExcluded: []string{"0.0.0.0/0 22 # parameters", "0.0.0.0/0 8000-8201 # parameters", "0.0.0.0/0 9000-9001 # parameters", "::/0 22 # parameters", "::/0 8000-8201 # parameters", "::/0 9000-9001 # parameters"},
		},
		{
			name:         "several ports in one entry are rejected, not glued into another port",
			actionConfig: map[string]any{"excludePort": []any{"22 80"}},
			wantErr:      "invalid exclude port",
		},
		{
			name:         "ranges adding up to all ports are rejected",
			actionConfig: map[string]any{"excludePort": []any{"1-30000", "30001-65534"}},
			wantErr:      "excluding all ports",
		},
		{
			name:         "invalid excludePort is rejected",
			actionConfig: map[string]any{"excludePort": []any{"not-a-port"}},
			wantErr:      "invalid exclude port: invalid port range",
		},
		{
			name:         "excluding all ports is rejected",
			actionConfig: map[string]any{"excludePort": []any{"*"}},
			wantErr:      "excluding all ports",
		},
		{
			name:         "excluding the full port range is rejected",
			actionConfig: map[string]any{"excludePort": []any{"1-65534"}},
			wantErr:      "excluding all ports",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filter, _, err := mapToNetworkFilter(context.Background(), nil, netfault.SidecarOpts{}, tt.actionConfig, nil)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			var parameterExcludes []string
			for _, e := range filter.Exclude {
				if e.Comment == "parameters" {
					parameterExcludes = append(parameterExcludes, e.String())
				}
			}
			require.ElementsMatch(t, tt.wantExcluded, parameterExcludes)
		})
	}
}

func Test_packetLevelOnlyParametersSet(t *testing.T) {
	require.Empty(t, packetLevelOnlyParametersSet(map[string]interface{}{"excludePort": []any{""}, "hostname": []any{"example.com"}}))
	require.Equal(t, []string{"Exclude hostnames", "Exclude ports", "Network interface"}, packetLevelOnlyParametersSet(map[string]interface{}{
		"excludeHostname":  []any{"example.com"},
		"excludePort":      []any{"22"},
		"networkInterface": []any{"eth0"},
	}))
}
