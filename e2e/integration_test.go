// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2025 Steadybit GmbH

/*
 * Copyright 2024 steadybit GmbH. All rights reserved.
 */

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/ntp"
	"github.com/rs/zerolog/log"
	"github.com/steadybit/action-kit/go/action_kit_api/v2"
	"github.com/steadybit/action-kit/go/action_kit_commons/diskfill"
	"github.com/steadybit/action-kit/go/action_kit_test/e2e"
	"github.com/steadybit/discovery-kit/go/discovery_kit_api"
	"github.com/steadybit/discovery-kit/go/discovery_kit_test/validate"
	"github.com/steadybit/extension-host/exthost"
	"github.com/steadybit/extension-kit/extutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

var (
	defaultExecutionContext = &action_kit_api.ExecutionContext{
		AgentAwsAccountId: nil,
		RestrictedEndpoints: new([]action_kit_api.RestrictedEndpoint{
			{
				Name:    "minikube ssh",
				Url:     "",
				Cidr:    "0.0.0.0/0",
				PortMin: 22,
				PortMax: 22,
			},
			{
				Name:    "minikube ssh",
				Url:     "",
				Cidr:    "::/0",
				PortMin: 22,
				PortMax: 22,
			},
			{
				Name:    "minikube k8s api",
				Url:     "",
				Cidr:    "0.0.0.0/0",
				PortMin: 8443,
				PortMax: 8443,
			},
			{
				Name:    "minikube k8s api",
				Url:     "",
				Cidr:    "::/0",
				PortMin: 8443,
				PortMax: 8443,
			},
			{
				Name:    "kubelet",
				Url:     "",
				Cidr:    "0.0.0.0/0",
				PortMin: 10250,
				PortMax: 10250,
			},
			{
				Name:    "kubelet",
				Url:     "",
				Cidr:    "::/0",
				PortMin: 10250,
				PortMax: 10250,
			},
		}),
	}
	steadybitCIDRs = getCIDRsFor("steadybit.com", 16)
)

func getTarget(m *e2e.Minikube) *action_kit_api.Target {
	return &action_kit_api.Target{
		Attributes: map[string][]string{
			"host.hostname": {m.Profile},
		},
	}
}

func TestWithMinikube(t *testing.T) {
	// Started before the extension is installed, so the OTLP endpoint the
	// extension is configured with is already accepting traces at startup.
	collector := startOtlpCollector(t, fmt.Sprintf(":%d", otlpCollectorPort))
	defer collector.close()

	extFactory := e2e.HelmExtensionFactory{
		Name: "extension-host",
		Port: 8085,
		ExtraArgs: func(m *e2e.Minikube) []string {
			args := []string{
				"--set", fmt.Sprintf("container.runtime=%s", m.Runtime),
				"--set", "discovery.attributes.excludes.host={host.nic}",
				"--set", "discovery.hostnameFromKubernetes=true",
				"--set", "logging.level=info",
			}
			// Published before install so the chart can mount it; this enables the
			// HTTPS path of the dependency faults. Not fatal: ExtraArgs runs outside a
			// test, so leaving the CA unset makes only the HTTPS case fail, with a
			// readable assertion.
			if err := createInterceptCASecret(m); err != nil {
				log.Warn().Err(err).Msg("failed to publish the interception CA secret")
			} else {
				args = append(args, "--set", "tlsIntercept.existingSecret="+tlsInterceptSecretName)
			}
			return append(args, otelExtraArgs()...)
		},
	}

	e2e.WithMinikube(t, getMinikubeOptions(), &extFactory, []e2e.WithMinikubeTestCase{
		{
			Name: "validate discovery",
			Test: validateDiscovery,
		},
		{
			Name: "target discovery",
			Test: testDiscovery,
		},
		{
			Name: "otel tracing",
			Test: testOtelTracing(collector),
		},
		{
			Name: "stress cpu",
			Test: testStressCpu,
		},
		{
			Name: "stress memory",
			Test: testStressMemory,
		}, {
			Name: "stress io",
			Test: testStressIo,
		},
		{
			Name: "stress combine cpu and memory on same container",
			Test: testStressCombined,
		},
		{
			Name: "time travel",
			Test: testTimeTravel,
		},
		{
			Name: "stop process",
			Test: testStopProcess,
		},
		{
			Name: "network delay",
			Test: testNetworkDelay,
		},
		{
			Name: "network delay (TCP PSH)",
			Test: testNetworkDelayTcpPsh,
		},
		{
			Name: "network delay with too many exclude ports",
			Test: testNetworkDelayTooManyExcludePorts,
		},
		{
			Name: "network blackhole",
			Test: testNetworkBlackhole,
		},
		{
			Name: "network blackhole localhost",
			Test: testNetworkBlackholeLocalhost,
		},
		{
			Name: "network tcp reset",
			Test: testNetworkTcpReset,
		},
		{
			Name: "network tcp reset L7 with no ports",
			Test: testNetworkTcpResetL7AllPorts,
		},
		{
			Name: "network dependency fault attack localhost",
			Test: testNetworkDependencyFaultAttackLocalhost,
		},
		{
			Name: "network dependency fault percentage per request (HTTP and HTTPS, intercept and L7 reset)",
			Test: testNetworkDependencyFaultPercentage,
		},
		{
			Name: "network block dns",
			Test: testNetworkBlockDns,
		},
		{
			Name: "network dns error injection",
			Test: testNetworkDNSErrorInjection,
		},
		{
			Name: "network limit bandwidth",
			Test: testNetworkLimitBandwidth,
		},
		{
			Name: "network package loss",
			Test: testNetworkPackageLoss,
		},
		{
			Name: "network package corruption",
			Test: testNetworkPackageCorruption,
		},
		{
			Name: "network delay and bandwidth on the same container should error",
			Test: testNetworkDelayAndBandwidthOnSameContainer,
		},
		{
			Name: "fill disk",
			Test: testFillDisk,
		},
		{
			Name: "fill disk invalid path",
			Test: testFillDiskInvalidPath,
		},
		{
			Name: "fill disk is freed when the extension is killed",
			Test: testFillDiskFreedWhenExtensionKilled,
		},
		{
			Name: "shutdown host",
			Test: testShutdownHost, // if you run this test locally, you will need to restart your docker machine
		}, {
			Name: "fill memory",
			Test: testFillMemory,
		}, {
			Name: "network delay preserves pre-existing root qdisc",
			Test: testNetworkRootQdiscPreserved,
		},
	})
}

func testStressCpu(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	config := map[string]any{
		"duration": 50000,
		"workers":  0,
		"cpuLoad":  50,
	}
	action, err := e.RunAction(exthost.BaseActionID+".stress-cpu", getTarget(m), config, nil)
	require.NoError(t, err)

	e2e.AssertProcessRunningInContainer(t, m, e.Pod, "extension", "stress-ng", true)
	require.NoError(t, action.Cancel())
	requireAllSidecarsCleanedUp(t, m, e)
}

func testStressMemory(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	tests := []struct {
		name          string
		failOnOomKill bool
		performKill   bool
		wantedErr     *string
	}{
		{
			name:          "should perform successfully",
			failOnOomKill: false,
			performKill:   false,
			wantedErr:     nil,
		}, {
			name:          "should fail on oom kill",
			failOnOomKill: true,
			performKill:   true,
			wantedErr:     new("exit status 137"),
		}, {
			name:          "should not fail on oom kill",
			failOnOomKill: false,
			performKill:   true,
			wantedErr:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := map[string]any{
				"duration":      100000,
				"percentage":    1,
				"failOnOomKill": tt.failOnOomKill,
			}

			action, err := e.RunAction(fmt.Sprintf("%s.stress-mem", exthost.BaseActionID), getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			e2e.AssertProcessRunningInContainer(t, m, e.Pod, "extension", "stress-ng", true)

			if tt.performKill {
				println("performing kill")
				require.NoError(t, m.SshExec("sudo pkill -9 stress-ng").Run())
			}

			if tt.wantedErr == nil {
				require.NoError(t, action.Cancel())
			} else {
				err := action.Wait()
				require.ErrorContains(t, err, *tt.wantedErr)
			}
			e2e.AssertProcessNOTRunningInContainer(t, m, e.Pod, "extension", "stress-ng")
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testStressIo(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	err := m.SshExec("sudo", "mkdir", "-p", "/stressng").Run()
	require.NoError(t, err)

	for _, mode := range []string{"read_write_and_flush", "read_write", "flush"} {
		t.Run(mode, func(t *testing.T) {
			config := map[string]any{
				"duration":          20000,
				"workers":           1,
				"mbytes_per_worker": 50,
				"path":              "/stressng",
				"mode":              mode,
			}

			action, err := e.RunAction(exthost.BaseActionID+".stress-io", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			e2e.AssertProcessRunningInContainer(t, m, e.Pod, "extension", "stress-ng", true)
			require.NoError(t, action.Cancel())
			e2e.AssertProcessNOTRunningInContainer(t, m, e.Pod, "extension", "stress-ng")

			out, err := runInMinikube(m, "ls", "/stressng")
			require.NoError(t, err)
			require.Empty(t, strings.TrimSpace(string(out)), "no stress-ng directories must be present")
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testTimeTravel(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	log.Info().Msg("Starting testTimeTravel")
	offset := int((360 * time.Second).Milliseconds())
	config := map[string]any{
		"duration":   30000,
		"offset":     offset,
		"disableNtp": true,
	}

	normalOffset, err := getExtensionPodTimeOffset(m, e)
	require.NoError(t, err)

	action, err := e.RunAction(exthost.BaseActionID+".timetravel", getTarget(m), config, nil)
	defer func() { _ = action.Cancel() }()
	require.NoError(t, err)

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		adjustedOffset, err := getExtensionPodTimeOffset(m, e)
		require.NoError(c, err)
		assert.InDelta(c, offset, (adjustedOffset - normalOffset).Milliseconds(), 2000)
	}, 10*time.Second, 1*time.Second, "time travel failed to apply offset")

	// rollback
	require.NoError(t, action.Cancel())
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		adjustedOffset, err := getExtensionPodTimeOffset(m, e)
		require.NoError(c, err)
		assert.InDelta(c, 0, (adjustedOffset - normalOffset).Milliseconds(), 2000)
	}, 10*time.Second, 1*time.Second, "time travel failed to rollback offset")
}

func getExtensionPodTimeOffset(m *e2e.Minikube, e *e2e.Extension) (time.Duration, error) {
	var lastErr error
	for attempt := range 3 {
		var g errgroup.Group
		chPodTime := make(chan time.Time, 1)
		chNtpTime := make(chan time.Time, 1)

		g.Go(func() error {
			out, err := m.PodExec(e.Pod, "extension", "date", "+%s%N")
			if err != nil {
				return err
			}

			epochNanos := extutil.ToInt64(strings.TrimSpace(out))
			if epochNanos == 0 {
				return fmt.Errorf("failed to get container time")
			}

			chPodTime <- time.Unix(0, epochNanos)
			return nil
		})

		g.Go(func() error {
			ntpTime, err := ntp.Time("pool.ntp.org")
			if err != nil {
				return err
			}
			chNtpTime <- ntpTime
			return nil
		})

		if err := g.Wait(); err != nil {
			lastErr = err
			log.Warn().Err(err).Int("attempt", attempt+1).Msg("failed to get time offset, retrying")
			continue
		}

		return (<-chPodTime).Sub(<-chNtpTime), nil
	}
	return 0, lastErr
}

func validateDiscovery(t *testing.T, _ *e2e.Minikube, e *e2e.Extension) {
	assert.NoError(t, validate.ValidateEndpointReferences("/", e.Client))
}

func testDiscovery(t *testing.T, _ *e2e.Minikube, e *e2e.Extension) {
	log.Info().Msg("Starting testDiscovery")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	target, err := e2e.PollForTarget(ctx, e, exthost.BaseActionID+".host", func(target discovery_kit_api.Target) bool {
		log.Debug().Msgf("targetHost: %v", target.Attributes["host.hostname"])
		return e2e.HasAttribute(target, "host.hostname", "e2e-docker")
	})

	require.NoError(t, err)
	assert.Equal(t, target.TargetType, exthost.BaseActionID+".host")
	assert.NotContains(t, target.Attributes, "host.nic")
	// minikube's docker driver shares the runner's kernel, so the extension sees the runner's DMI table
	if _, err := os.Stat("/sys/class/dmi/id/product_uuid"); err == nil {
		assert.NotEmpty(t, target.Attributes["host.bios.uuid"])
	}
}

func testStopProcess(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	log.Info().Msg("Starting testStopProcess")
	config := map[string]any{
		"duration": 10000,
		"graceful": true,
		"process":  "tail",
		"delay":    1,
	}

	e2e.AssertProcessNOTRunningInContainer(t, m, e.Pod, "extension", "tail")
	go func() {
		_, _ = m.PodExec(e.Pod, "extension", "tail", "-f", "/dev/null")
	}()

	e2e.AssertProcessRunningInContainer(t, m, e.Pod, "extension", "tail", true)

	action, err := e.RunAction(exthost.BaseActionID+".stop-process", getTarget(m), config, nil)
	require.NoError(t, err)
	e2e.AssertProcessNOTRunningInContainer(t, m, e.Pod, "extension", "tail")
	require.NoError(t, action.Cancel())
}

func testShutdownHost(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	t.Skip("Deactivated cause otherwise the shutdown will prevent the coverage collection from the tests above must be the last test, because it will shutdown the minikube host (minikube cannot be restarted")

	log.Info().Msg("Starting testShutdownHost")
	config := map[string]any{
		"reboot": true,
	}

	_, err := e.RunAction(exthost.BaseActionID+".shutdown", getTarget(m), config, nil)
	require.NoError(t, err)
	e2e.Retry(t, 5, 1*time.Second, func(r *e2e.R) {
		_, err = m.PodExec(e.Pod, "extension", "tail", "-f", "/dev/null")
		if err == nil {
			r.Failed = true
			_, _ = fmt.Fprintf(r.Log, "expected error but got none")
		} else {
			log.Debug().Msgf("err: %v", err)
		}
	})
	assert.Error(t, err)
}

func testNetworkBlackhole(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	nginx := e2e.Nginx{Minikube: m}
	err := nginx.Deploy("nginx-network-blackhole")
	require.NoError(t, err, "failed to create pod")
	defer func() { _ = nginx.Delete() }()

	gateway := nginxDefaultGateway(t, &nginx)

	tests := []struct {
		name             string
		ip               []string
		hostname         []string
		port             []string
		excludePort      []string
		wantedReachable  bool
		wantedReachesUrl bool
		wantedCanPing    bool
	}{
		{
			name:             "should blackhole all traffic",
			wantedReachable:  false,
			wantedReachesUrl: false,
			wantedCanPing:    false,
		},
		{
			name:             "should blackhole only port 8080 traffic",
			port:             []string{"8080"},
			wantedReachable:  true,
			wantedReachesUrl: true,
			wantedCanPing:    true,
		},
		{
			name:             "should blackhole only port 80, 443 traffic",
			port:             []string{"80", "443"},
			wantedReachable:  false,
			wantedReachesUrl: false,
			wantedCanPing:    true,
		},
		{
			name:             "should blackhole only traffic for steadybit.com",
			hostname:         []string{"steadybit.com"},
			wantedReachable:  true,
			wantedReachesUrl: false,
			wantedCanPing:    true,
		},
		{
			name:             "should blackhole only traffic for steadybit.com",
			ip:               steadybitCIDRs,
			wantedReachable:  true,
			wantedReachesUrl: false,
			wantedCanPing:    true,
		},
		{
			name:             "should blackhole all traffic but the excluded port 80",
			excludePort:      []string{"80"},
			wantedReachable:  true,
			wantedReachesUrl: false,
			wantedCanPing:    false,
		},
	}

	for _, tt := range tests {
		config := map[string]any{
			"duration":    30000,
			"ip":          tt.ip,
			"hostname":    tt.hostname,
			"port":        tt.port,
			"excludePort": tt.excludePort,
		}

		t.Run(tt.name, func(t *testing.T) {
			nginx.AssertIsReachable(t, true)
			nginx.AssertCanReach(t, "https://steadybit.com", true)
			assertNginxCanPing(t, &nginx, gateway, true)

			action, err := e.RunAction(exthost.BaseActionID+".network_blackhole", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			nginx.AssertIsReachable(t, tt.wantedReachable)
			nginx.AssertCanReach(t, "https://steadybit.com", tt.wantedReachesUrl)
			assertNginxCanPing(t, &nginx, gateway, tt.wantedCanPing)

			require.NoError(t, action.Cancel())
			nginx.AssertIsReachable(t, true)
			nginx.AssertCanReach(t, "https://steadybit.com", true)
			assertNginxCanPing(t, &nginx, gateway, true)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

// kubeletHealthzPort is served by the kubelet on 127.0.0.1 only, so it is a
// loopback-only listener on the node we can use to probe localhost traffic.
const kubeletHealthzPort = "10248"

func testNetworkBlackholeLocalhost(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	nginx := e2e.Nginx{Minikube: m}
	err := nginx.Deploy("nginx-network-blackhole-localhost")
	require.NoError(t, err, "failed to create pod")
	defer func() { _ = nginx.Delete() }()

	tests := []struct {
		name                     string
		blockLocalhost           bool
		excludeIp                []string
		wantedLocalhostReachable bool
	}{
		{
			name:                     "should not blackhole localhost traffic by default",
			blockLocalhost:           false,
			wantedLocalhostReachable: true,
		},
		{
			name:                     "should blackhole localhost traffic when enabled",
			blockLocalhost:           true,
			wantedLocalhostReachable: false,
		},
		{
			name:                     "should not blackhole excluded localhost traffic",
			blockLocalhost:           true,
			excludeIp:                []string{"127.0.0.1"},
			wantedLocalhostReachable: true,
		},
	}

	for _, tt := range tests {
		config := map[string]any{
			"duration":       30000,
			"port":           []string{kubeletHealthzPort},
			"excludeIp":      tt.excludeIp,
			"blockLocalhost": tt.blockLocalhost,
		}

		t.Run(tt.name, func(t *testing.T) {
			assertNodeLocalhostReachable(t, m, true)
			nginx.AssertIsReachable(t, true)

			action, err := e.RunAction(exthost.BaseActionID+".network_blackhole", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			assertNodeLocalhostReachable(t, m, tt.wantedLocalhostReachable)
			// non-matching traffic must stay untouched
			nginx.AssertIsReachable(t, true)

			require.NoError(t, action.Cancel())
			assertNodeLocalhostReachable(t, m, true)
			assertNodeHasDefaultLocalRule(t, m)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

// assertNodeLocalhostReachable checks whether the kubelet healthz endpoint on
// the node's loopback interface answers.
func assertNodeLocalhostReachable(t *testing.T, m *e2e.Minikube, expected bool) {
	t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%s/healthz", kubeletHealthzPort)
	e2e.Retry(t, 8, 500*time.Millisecond, func(r *e2e.R) {
		out, err := nodeExec(m, "curl", "-s", "-m", "2", url)
		if expected && err != nil {
			r.Failed = true
			_, _ = fmt.Fprintf(r.Log, "expected %s to be reachable on the node, but was not: %s: %s", url, err, out)
		} else if !expected && err == nil {
			r.Failed = true
			_, _ = fmt.Fprintf(r.Log, "expected %s not to be reachable on the node, but was: %s", url, out)
		}
	})
}

// nodeExec runs a command on the minikube node and returns its combined output.
func nodeExec(m *e2e.Minikube, arg ...string) ([]byte, error) {
	cmd := m.SshExec(arg...)
	// SshExec presets stdout/stderr, which CombinedOutput refuses to overwrite
	cmd.Stdout, cmd.Stderr = nil, nil
	return cmd.CombinedOutput()
}

// assertNodeHasDefaultLocalRule checks the routing rules are back to the
// kernel default after the attack was reverted: exactly one local table
// lookup, the `0: from all lookup local` rule.
func assertNodeHasDefaultLocalRule(t *testing.T, m *e2e.Minikube) {
	t.Helper()
	for _, family := range []string{"-4", "-6"} {
		out, err := nodeExec(m, "ip", family, "rule", "show")
		if family == "-6" && err != nil {
			// IPv6 disabled on the node, the attack does not touch ipv6 rules either
			continue
		}
		require.NoError(t, err, string(out))

		var localRules []string
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "lookup local") {
				localRules = append(localRules, strings.Join(strings.Fields(line), " "))
			}
		}
		assert.Equal(t, []string{"0: from all lookup local"}, localRules, "ip %s rules not restored:\n%s", family, out)
	}
}

// nginxDefaultGateway returns the nginx pod's default-route gateway, used as an
// in-cluster ICMP target. It reliably answers ping when reachable and is still
// covered by a blackhole spanning 0.0.0.0/0, unlike a public host whose ICMP
// egress is unreliable on CI networks.
func nginxDefaultGateway(t *testing.T, nginx *e2e.Nginx) string {
	t.Helper()
	out, err := nginx.Minikube.PodExec(nginx.Pod, "nginx", "ip", "-4", "route", "show", "default")
	require.NoError(t, err)
	fields := strings.Fields(out)
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	require.Failf(t, "default gateway not found", "could not parse default gateway from %q", out)
	return ""
}

// assertNginxCanPing runs a single ICMP echo from the nginx container to host
// and asserts whether it succeeds. It exercises a protocol without ports, which
// a port-scoped blackhole must leave untouched while a portless one must block.
func assertNginxCanPing(t *testing.T, nginx *e2e.Nginx, host string, expected bool) {
	t.Helper()
	e2e.Retry(t, 8, 500*time.Millisecond, func(r *e2e.R) {
		out, err := nginx.Minikube.PodExec(nginx.Pod, "nginx", "ping", "-c", "1", "-W", "2", host)
		if expected && err != nil {
			r.Failed = true
			_, _ = fmt.Fprintf(r.Log, "expected %s to be pingable from nginx, but was not: %s: %s", host, err, out)
		} else if !expected && err == nil {
			r.Failed = true
			_, _ = fmt.Fprintf(r.Log, "expected %s not to be pingable from nginx, but was", host)
		}
	})
}

func testNetworkTcpReset(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	nginx := e2e.Nginx{Minikube: m}
	err := nginx.Deploy("nginx-network-tcp-reset")
	require.NoError(t, err, "failed to create pod")
	defer func() { _ = nginx.Delete() }()

	tests := []struct {
		name             string
		ip               []string
		hostname         []string
		port             []string
		excludePort      []string
		interfaces       []string
		wantedReachable  bool
		wantedReachesUrl bool
	}{
		{
			name:             "should reset all traffic",
			wantedReachable:  false,
			wantedReachesUrl: false,
		},
		{
			name:             "should reset only port 8080 traffic",
			port:             []string{"8080"},
			wantedReachable:  true,
			wantedReachesUrl: true,
		},
		{
			name:             "should reset only port 80, 443 traffic",
			port:             []string{"80", "443"},
			wantedReachable:  false,
			wantedReachesUrl: false,
		},
		{
			name:             "should reset only traffic for steadybit.com",
			hostname:         []string{"steadybit.com"},
			wantedReachable:  true,
			wantedReachesUrl: false,
		},
		{
			name:             "should reset only traffic for steadybit.com using CIDRs",
			ip:               steadybitCIDRs,
			wantedReachable:  true,
			wantedReachesUrl: false,
		},
		{
			name:             "should not reset traffic for non-matching ip",
			ip:               []string{"8.8.0.0/16"},
			wantedReachable:  true,
			wantedReachesUrl: true,
		},
		{
			name:             "should reset only port 80, 443 traffic on eth0",
			port:             []string{"80", "443"},
			interfaces:       []string{"eth0"},
			wantedReachable:  false,
			wantedReachesUrl: false,
		},
		{
			name:             "should reset all traffic but the excluded port 80",
			excludePort:      []string{"80"},
			wantedReachable:  true,
			wantedReachesUrl: false,
		},
		{
			name:             "should reset port 443 traffic only, as port 80 is excluded",
			port:             []string{"80", "443"},
			excludePort:      []string{"80"},
			wantedReachable:  true,
			wantedReachesUrl: false,
		},
	}

	for _, tt := range tests {
		config := map[string]any{
			"duration":         30000,
			"ip":               tt.ip,
			"hostname":         tt.hostname,
			"port":             tt.port,
			"excludePort":      tt.excludePort,
			"networkInterface": tt.interfaces,
		}

		t.Run(tt.name, func(t *testing.T) {
			nginx.AssertIsReachable(t, true)
			nginx.AssertCanReach(t, "https://steadybit.com", true)

			action, err := e.RunAction(exthost.BaseActionID+".network_tcp_reset", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			nginx.AssertIsReachable(t, tt.wantedReachable)
			nginx.AssertCanReach(t, "https://steadybit.com", tt.wantedReachesUrl)

			require.NoError(t, action.Cancel())
			nginx.AssertIsReachable(t, true)
			nginx.AssertCanReach(t, "https://steadybit.com", true)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

// testNetworkTcpResetL7AllPorts runs the L7 reset with no ports, so the proxy
// captures every port. On a host it hooks the node's OUTPUT chain, so the
// traffic under test is the node's own (curl via ssh), not a pod's — forwarded
// pod traffic never passes OUTPUT.
func testNetworkTcpResetL7AllPorts(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	nginx := e2e.Nginx{Minikube: m}
	require.NoError(t, nginx.Deploy("nginx-network-tcp-reset-l7"), "failed to create pod")
	defer func() { _ = nginx.Delete() }()
	pod, err := m.GetPod(nginx.Pod)
	require.NoError(t, err)
	// Captured, but not a dependency hostname: must be forwarded untouched.
	nginxUrl := "http://" + pod.Status.PodIP

	const host = "steadybit.com"
	assertNodeCanReach(t, m, "https://"+host, true)
	assertNodeCanReach(t, m, nginxUrl, true)

	config := map[string]any{
		"duration": 60000, "l7": true, "hostname": []string{host},
		"percentage": 100, "port": []string{},
	}
	// Use an empty execution context instead of defaultExecutionContext. Its
	// restricted endpoints are 0.0.0.0/0 on ports 22/8443/10250, but the proxy
	// can only exclude IP ranges, not ports — so each becomes "exclude every
	// address" and nothing would be intercepted.
	action, err := e.RunAction(exthost.BaseActionID+".network_tcp_reset", getTarget(m), config, &action_kit_api.ExecutionContext{})
	defer func() { _ = action.Cancel() }()
	require.NoError(t, err)

	assertNodeCanReach(t, m, "https://"+host, false)
	assertNodeCanReach(t, m, nginxUrl, true)

	require.NoError(t, action.Cancel())
	assertNodeCanReach(t, m, "https://"+host, true)
	requireAllSidecarsCleanedUp(t, m, e)
}

// testNetworkDependencyFaultAttackLocalhost checks that localhost traffic is
// only intercepted with Attack Localhost Traffic enabled. The localhost call
// goes to the kubelet healthz endpoint on the node's loopback with a Host
// header naming the dependency, like a local proxy forwarding to its backend.
// The call to steadybit.com shows the proxy is active in every case.
func testNetworkDependencyFaultAttackLocalhost(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	const localDependency = "local-dependency"
	const remoteDependency = "steadybit.com"
	// no space in the header: minikube ssh re-splits the arguments
	localhostCall := []string{"-H", "Host:" + localDependency, fmt.Sprintf("http://127.0.0.1:%s/healthz", kubeletHealthzPort)}
	remoteCall := []string{"http://" + remoteDependency}

	tests := []struct {
		name            string
		attackLocalhost bool
		port            []string
		wantedLocalCode string
	}{
		{
			name:            "should not intercept localhost traffic by default",
			attackLocalhost: false,
			port:            []string{kubeletHealthzPort, "80"},
			wantedLocalCode: "200",
		},
		{
			name:            "should intercept localhost traffic when enabled",
			attackLocalhost: true,
			port:            []string{kubeletHealthzPort, "80"},
			wantedLocalCode: "503",
		},
		{
			name:            "should intercept localhost traffic on all ports when enabled",
			attackLocalhost: true,
			port:            []string{},
			wantedLocalCode: "503",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertNodeHttpCode(t, m, localhostCall, "200")

			config := map[string]any{
				"duration": 60000, "hostname": []string{localDependency, remoteDependency},
				"percentage": 100, "port": tt.port, "httpStatus": 503,
				"attackLocalhost": tt.attackLocalhost,
			}
			// Empty execution context, see testNetworkTcpResetL7AllPorts.
			action, err := e.RunAction(exthost.BaseActionID+".network_dependency_http_response", getTarget(m), config, &action_kit_api.ExecutionContext{})
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			assertNodeHttpCode(t, m, remoteCall, "503")
			assertNodeHttpCode(t, m, localhostCall, tt.wantedLocalCode)

			require.NoError(t, action.Cancel())
			assertNodeHttpCode(t, m, localhostCall, "200")
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

// assertNodeHttpCode retries a curl from the minikube node until it returns
// the wanted status code.
func assertNodeHttpCode(t *testing.T, m *e2e.Minikube, curlArgs []string, wanted string) {
	t.Helper()
	args := append([]string{"curl", "-s", "-o", "/dev/null", "-m", "5", "-w", "%{http_code}"}, curlArgs...)
	e2e.Retry(t, 8, 500*time.Millisecond, func(r *e2e.R) {
		out, _ := nodeExec(m, args...)
		if code := strings.TrimSpace(string(out)); code != wanted {
			r.Failed = true
			_, _ = fmt.Fprintf(r.Log, "%v: expected %s, got %q", curlArgs, wanted, code)
		}
	})
}

// assertNodeCanReach checks whether url answers when requested from the
// minikube node itself.
func assertNodeCanReach(t *testing.T, m *e2e.Minikube, url string, expected bool) {
	t.Helper()
	e2e.Retry(t, 8, 500*time.Millisecond, func(r *e2e.R) {
		out, err := nodeExec(m, "curl", "-s", "-o", "/dev/null", "-m", "5", url)
		if expected && err != nil {
			r.Failed = true
			_, _ = fmt.Fprintf(r.Log, "expected %s to be reachable from the node, but was not: %s: %s", url, err, out)
		} else if !expected && err == nil {
			r.Failed = true
			_, _ = fmt.Fprintf(r.Log, "expected %s not to be reachable from the node, but was", url)
		}
	})
}

func testNetworkDelay(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	netperf := e2e.Netperf{Minikube: m}
	err := netperf.Deploy("delay")
	defer func() { _ = netperf.Delete() }()
	require.NoError(t, err)

	tests := []struct {
		name                string
		ip                  []string
		hostname            []string
		port                []string
		excludeIp           []string
		excludePort         []string
		interfaces          []string
		restrictedEndpoints []action_kit_api.RestrictedEndpoint
		wantedDelay         bool
	}{
		{
			name:                "should delay all traffic",
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         true,
		},
		{
			name:                "should delay only port 5000 traffic",
			port:                []string{"5000"},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         true,
		},
		{
			name:                "should delay only port 80 traffic",
			port:                []string{"80"},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         false,
		},
		{
			name:                "should delay only traffic for netperf",
			ip:                  []string{netperf.ServerIp},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         true,
		},
		{
			name:                "should delay only traffic for netperf using cidr",
			ip:                  []string{fmt.Sprintf("%s/32", netperf.ServerIp)},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         true,
		},
		{
			name:                "should not delay traffic for excluded cidr",
			excludeIp:           []string{fmt.Sprintf("%s/32", netperf.ServerIp)},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         false,
		},
		{
			name:                "should not delay traffic for excluded port",
			excludePort:         []string{"5000"},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         false,
		},
		{
			name:                "should not delay traffic for excluded port range",
			excludePort:         []string{"4999-5001"},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         false,
		},
		{
			name:                "should delay traffic when another port is excluded",
			excludePort:         []string{"1"},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         true,
		},
		{
			name:                "should not delay included port when it is excluded, too",
			port:                []string{"5000"},
			excludePort:         []string{"5000"},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			wantedDelay:         false,
		},
	}

	unaffectedLatency, err := netperf.MeasureLatency()
	require.NoError(t, err)

	for _, tt := range tests {
		networkDelay := 200
		config := map[string]any{
			"duration":           10000,
			"networkDelay":       networkDelay,
			"networkDelayJitter": false,
			"ip":                 tt.ip,
			"hostname":           tt.hostname,
			"port":               tt.port,
			"excludeIp":          tt.excludeIp,
			"excludePort":        tt.excludePort,
			"networkInterface":   tt.interfaces,
		}

		restrictedEndpoints := append(*defaultExecutionContext.RestrictedEndpoints, tt.restrictedEndpoints...)
		executionContext := &action_kit_api.ExecutionContext{RestrictedEndpoints: &restrictedEndpoints}

		t.Run(tt.name, func(t *testing.T) {
			action, err := e.RunAction(exthost.BaseActionID+".network_delay", getTarget(m), config, executionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			if tt.wantedDelay {
				netperf.AssertLatency(t, unaffectedLatency+time.Duration(networkDelay)*time.Millisecond*90/100, unaffectedLatency+time.Duration(networkDelay)*time.Millisecond*350/100)
			} else {
				netperf.AssertLatency(t, 0, unaffectedLatency*120/100)
			}
			require.NoError(t, action.Cancel())

			netperf.AssertLatency(t, 0, unaffectedLatency*120/100)

		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

// testNetworkRootQdiscPreserved exercises the Prepare-time preflight: an
// interface whose root qdisc is a kernel default (mq/noqueue/fq_codel/…) is
// accepted — `tc qdisc replace` grafts over it and the kernel restores it on
// revert — while an interface carrying a user-installed root qdisc (htb) is
// refused at Prepare so the attack never touches it.
//
// What we do *not* assert: the specific kind the kernel attaches as the new
// root after `qdisc del`. That's a kernel property dependent on device flags
// (`IFF_NO_QUEUE`) and `net.core.default_qdisc`, not this extension's
// behavior.
func testNetworkRootQdiscPreserved(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	tests := []struct {
		name             string
		ifc              string
		setupCmds        [][]string
		expectPrepareErr bool
	}{
		{
			name: "kernel-default qdisc (veth, noqueue) — attack runs",
			ifc:  "sb-test-veth0",
			setupCmds: [][]string{
				{"sudo", "ip", "link", "add", "sb-test-veth0", "type", "veth", "peer", "name", "sb-test-veth1"},
				{"sudo", "ip", "link", "set", "sb-test-veth0", "up"},
			},
		},
		{
			name: "user-installed qdisc (htb) — refused at prepare",
			ifc:  "sb-test-htb",
			setupCmds: [][]string{
				{"sudo", "ip", "link", "add", "sb-test-htb", "type", "dummy"},
				{"sudo", "ip", "link", "set", "sb-test-htb", "up"},
				{"sudo", "tc", "qdisc", "replace", "dev", "sb-test-htb", "root", "handle", "1:", "htb", "default", "30"},
			},
			expectPrepareErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, c := range tt.setupCmds {
				out, err := runInMinikube(m, c...)
				require.NoError(t, err, "setup command failed: %v: %s", c, string(out))
			}
			defer func() {
				_, _ = runInMinikube(m, "sudo", "ip", "link", "del", tt.ifc)
			}()

			config := map[string]any{
				"duration":           20000,
				"networkDelay":       100,
				"networkDelayJitter": false,
				"networkInterface":   []string{tt.ifc},
			}

			action, err := e.RunAction(exthost.BaseActionID+".network_delay", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()

			if tt.expectPrepareErr {
				require.Error(t, err, "expected Prepare to refuse the user-installed root qdisc")
				assert.Contains(t, err.Error(), "will not replace")
				// The attack must not have touched the interface.
				assert.NotEqual(t, "prio", rootQdiscKind(t, m, tt.ifc), "attack qdisc installed despite preflight failure")
				assert.Equal(t, "htb", rootQdiscKind(t, m, tt.ifc), "pre-existing htb root qdisc was modified")
				return
			}

			require.NoError(t, err)
			require.EventuallyWithT(t, func(t *assert.CollectT) {
				assert.Equal(t, "prio", rootQdiscKind(t, m, tt.ifc))
			}, 5*time.Second, 100*time.Millisecond, "attack did not install prio root qdisc")

			require.NoError(t, action.Cancel())

			require.EventuallyWithT(t, func(t *assert.CollectT) {
				assert.NotEqual(t, "prio", rootQdiscKind(t, m, tt.ifc), "attack qdisc still present after Cancel")
			}, 5*time.Second, 100*time.Millisecond)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

// rootQdiscKind returns the root qdisc kind of ifc on the minikube node, or
// "" on parse/SSH failure. Takes assert.TestingT (not require.TestingT) so it
// is safe to call from inside EventuallyWithT.
//
// Uses `tc qdisc show` (no -dev arg) and filters by interface so the parser
// stays in lockstep with the production parser in netfault/preflight.go.
// `tc qdisc show dev <ifc>` omits the `dev <ifc>` field from its output,
// which would require a separate parser.
func rootQdiscKind(t assert.TestingT, m *e2e.Minikube, ifc string) string {
	out, err := runInMinikube(m, "sudo", "tc", "qdisc", "show")
	if !assert.NoError(t, err, "tc qdisc show failed: %s", string(out)) {
		return ""
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 6 || fields[0] != "qdisc" || fields[3] != "dev" || fields[4] != ifc || fields[5] != "root" {
			continue
		}
		return fields[1]
	}
	return ""
}

// 1000 scattered single exclude ports need about 4000 tc commands, more than an
// interface supports: the attack must be refused at Prepare, before it touches the
// host, instead of starting without effect and failing at Stop.
func testNetworkDelayTooManyExcludePorts(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	var ports []string
	for i := 0; i < 1000; i++ {
		ports = append(ports, strconv.Itoa(20001+2*i)) // not adjacent, so they cannot merge into ranges
	}
	config := map[string]any{
		"duration":     10000,
		"networkDelay": 200,
		"excludePort":  ports,
	}

	action, err := e.RunAction(exthost.BaseActionID+".network_delay", getTarget(m), config, defaultExecutionContext)
	defer func() { _ = action.Cancel() }()
	require.ErrorContains(t, err, "tc commands per network interface")
	require.ErrorContains(t, err, "use port ranges")

	requireAllSidecarsCleanedUp(t, m, e)
}

func testNetworkDelayTcpPsh(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	if m.Runtime == "cri-o" && m.Driver == "docker" {
		t.Skip("Due to https://github.com/kubernetes/minikube/issues/16371 this test is skipped for cri-o")
	}

	nginx := e2e.Nginx{Minikube: m}
	err := nginx.Deploy("nginx-network-delay")
	require.NoError(t, err, "failed to create pod")
	defer func() { _ = nginx.Delete() }()

	pod, err := m.GetPod(nginx.Pod)
	require.NoError(t, err)

	tests := []struct {
		name                string
		ip                  []string
		hostname            []string
		port                []string
		interfaces          []string
		restrictedEndpoints []action_kit_api.RestrictedEndpoint
		tcpPshOnly          bool
		wantedDelay         bool
	}{
		{
			name:                "should delay all traffic",
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			tcpPshOnly:          true,
			wantedDelay:         true,
		},
		{
			name:                "should delay only port 5000 traffic",
			port:                []string{"5000"},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			tcpPshOnly:          true,
			wantedDelay:         false,
		},
		{
			name:                "should delay only port 80 traffic",
			port:                []string{"80"},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			tcpPshOnly:          true,
			wantedDelay:         true,
		},
		{
			name:                "should delay only traffic for nginx",
			ip:                  []string{pod.Status.PodIP},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			tcpPshOnly:          true,
			wantedDelay:         true,
		},
		{
			name:                "should delay only traffic for nginx using cidr",
			ip:                  []string{fmt.Sprintf("%s/32", pod.Status.PodIP)},
			restrictedEndpoints: generateRestrictedEndpoints(1500),
			tcpPshOnly:          true,
			wantedDelay:         true,
		},
	}

	nginx.AssertIsReachable(t, true)

	unaffectedLatency, err := nginx.MeasureHttpLatency()
	require.NoError(t, err)

	for _, tt := range tests {
		networkDelay := 500
		config := map[string]any{
			"duration":           400000,
			"networkDelay":       networkDelay,
			"networkDelayJitter": false,
			"ip":                 tt.ip,
			"hostname":           tt.hostname,
			"port":               tt.port,
			"networkInterface":   tt.interfaces,
			"tcpDataPacketsOnly": tt.tcpPshOnly,
		}

		t.Run(tt.name, func(t *testing.T) {
			restrictedEndpoints := append(*defaultExecutionContext.RestrictedEndpoints, tt.restrictedEndpoints...)
			executionContext := &action_kit_api.ExecutionContext{RestrictedEndpoints: &restrictedEndpoints}

			action, err := e.RunAction(fmt.Sprintf("%s.network_delay", exthost.BaseActionID), getTarget(m), config, executionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			if tt.wantedDelay {
				nginx.AssertHttpLatency(t, unaffectedLatency+time.Duration(networkDelay)*time.Millisecond*90/100, unaffectedLatency+time.Duration(networkDelay*3)*time.Millisecond*110/100)
			} else {
				nginx.AssertHttpLatency(t, 0, unaffectedLatency+40*time.Millisecond)
			}
			require.NoError(t, action.Cancel())

			nginx.AssertHttpLatency(t, 0, unaffectedLatency+40*time.Millisecond)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testNetworkPackageLoss(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	iperf := e2e.Iperf{Minikube: m}
	err := iperf.Deploy("loss")
	defer func() { _ = iperf.Delete() }()
	require.NoError(t, err)
	tests := []struct {
		name        string
		ip          []string
		hostname    []string
		port        []string
		excludePort []string
		interfaces  []string
		wantedLoss  bool
	}{
		{
			name:       "should loose packages on all traffic",
			wantedLoss: true,
		},
		{
			name:       "should loose packages only on port 5001 traffic",
			port:       []string{"5001"},
			wantedLoss: true,
		},
		{
			name:       "should loose packages only on port 80 traffic",
			port:       []string{"80"},
			wantedLoss: false,
		},
		{
			name:       "should loose packages only traffic for iperf server",
			ip:         []string{iperf.ServerIp},
			wantedLoss: true,
		},
		{
			name:        "should not loose packages on excluded port 5001 traffic",
			excludePort: []string{"5001"},
			wantedLoss:  false,
		},
	}

	for _, tt := range tests {
		percentage := 10
		config := map[string]any{
			"duration":         50000,
			"percentage":       percentage,
			"ip":               tt.ip,
			"hostname":         tt.hostname,
			"port":             tt.port,
			"excludePort":      tt.excludePort,
			"networkInterface": tt.interfaces,
		}

		t.Run(tt.name, func(t *testing.T) {
			action, err := e.RunAction(exthost.BaseActionID+".network_package_loss", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			if tt.wantedLoss {
				iperf.AssertPackageLoss(t, float64(percentage)*0.7, float64(percentage)*1.4)
			} else {
				iperf.AssertPackageLoss(t, 0, 5)
			}
			require.NoError(t, action.Cancel())

			iperf.AssertPackageLoss(t, 0, 5)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testNetworkPackageCorruption(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	iperf := e2e.Iperf{Minikube: m}
	err := iperf.Deploy("corruption")
	defer func() { _ = iperf.Delete() }()
	require.NoError(t, err)

	tests := []struct {
		name             string
		ip               []string
		hostname         []string
		port             []string
		excludePort      []string
		interfaces       []string
		wantedCorruption bool
	}{
		{
			name:             "should corrupt packages on all traffic",
			wantedCorruption: true,
		},
		{
			name:             "should corrupt packages only on port 5001 traffic",
			port:             []string{"5001"},
			wantedCorruption: true,
		},
		{
			name:             "should corrupt packages only on port 80 traffic",
			port:             []string{"80"},
			wantedCorruption: false,
		},
		{
			name:             "should corrupt packages only traffic for iperf server",
			ip:               []string{iperf.ServerIp},
			wantedCorruption: true,
		},
		{
			name:             "should not corrupt packages on excluded port 5001 traffic",
			excludePort:      []string{"5001"},
			wantedCorruption: false,
		},
	}

	for _, tt := range tests {
		corruption := 10
		config := map[string]any{
			"duration":          20000,
			"networkCorruption": corruption,
			"ip":                tt.ip,
			"hostname":          tt.hostname,
			"port":              tt.port,
			"excludePort":       tt.excludePort,
			"networkInterface":  tt.interfaces,
		}

		t.Run(tt.name, func(t *testing.T) {
			e2e.Retry(t, 3, 1*time.Second, func(r *e2e.R) {
				action, err := e.RunAction(exthost.BaseActionID+".network_package_corruption", getTarget(m), config, defaultExecutionContext)
				defer func() { _ = action.Cancel() }()
				if err != nil {
					r.Failed = true
					_, _ = fmt.Fprintf(r.Log, "failed to run action: %s\n", err)
					if strings.Contains(err.Error(), "Cannot find device") {
						// the previous test's iperf pods were deleted between prepare and start, taking their veth with them
						_, _ = fmt.Fprintf(r.Log, "known issue, see Kanbanize #27563: host network attacks fail to start when a pod is deleted between prepare and start\n")
					}
					return
				}

				if tt.wantedCorruption {
					packageLossResult := iperf.AssertPackageLossWithRetry(float64(corruption)*0.7, float64(corruption)*1.3, 8)
					if !packageLossResult {
						r.Failed = true
					}
				} else {
					packageLossResult := iperf.AssertPackageLossWithRetry(0, 5, 8)
					if !packageLossResult {
						r.Failed = true
					}
				}
				require.NoError(t, action.Cancel())

				packageLossResult := iperf.AssertPackageLossWithRetry(0, 5, 8)
				if !packageLossResult {
					r.Failed = true
				}
			})
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testNetworkLimitBandwidth(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	t.Skip("Skipping testNetworkLimitBandwidth because it does not work on minikube, but was tested manually on a real cluster")

	iperf := e2e.Iperf{Minikube: m}
	err := iperf.Deploy("bandwidth")
	defer func() { _ = iperf.Delete() }()
	require.NoError(t, err)

	tests := []struct {
		name        string
		ip          []string
		hostname    []string
		port        []string
		excludePort []string
		interfaces  []string
		wantedLimit bool
	}{
		{
			name:        "should limit bandwidth on all traffic",
			wantedLimit: true,
		},
		{
			name:        "should limit bandwidth only on port 5001 traffic",
			port:        []string{"5001"},
			wantedLimit: true,
		},
		{
			name:        "should limit bandwidth only on port 80 traffic",
			port:        []string{"80"},
			wantedLimit: false,
		},
		{
			name:        "should limit bandwidth only traffic for iperf server",
			ip:          []string{iperf.ServerIp},
			wantedLimit: true,
		},
		{
			name:        "should not limit bandwidth on excluded port 5001 traffic",
			excludePort: []string{"5001"},
			wantedLimit: false,
		},
	}

	unlimited, err := iperf.MeasureBandwidth()
	require.NoError(t, err)
	limited := unlimited / 3

	for _, tt := range tests {
		config := map[string]any{
			"duration":         30000,
			"bandwidth":        fmt.Sprintf("%dmbit", int(limited)),
			"ip":               tt.ip,
			"hostname":         tt.hostname,
			"port":             tt.port,
			"excludePort":      tt.excludePort,
			"networkInterface": tt.interfaces,
		}

		t.Run(tt.name, func(t *testing.T) {
			action, err := e.RunAction(exthost.BaseActionID+".network_bandwidth", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			if tt.wantedLimit {
				iperf.AssertBandwidth(t, limited*0.95, limited*1.05)
			} else {
				iperf.AssertBandwidth(t, unlimited*0.95, unlimited*1.05)
			}
			require.NoError(t, action.Cancel())
			iperf.AssertBandwidth(t, unlimited*0.95, unlimited*1.05)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testNetworkBlockDns(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	nginx := e2e.Nginx{Minikube: m}
	err := nginx.Deploy("nginx-network-block-dns")
	require.NoError(t, err, "failed to create pod")
	defer func() { _ = nginx.Delete() }()

	tests := []struct {
		name             string
		ip               []string
		hostname         []string
		dnsPort          uint
		wantedReachable  bool
		wantedReachesUrl bool
	}{
		{
			name:             "should block dns traffic",
			dnsPort:          53,
			wantedReachable:  true,
			wantedReachesUrl: false,
		},
		{
			name:             "should block dns traffic on port 5353",
			dnsPort:          5353,
			wantedReachable:  true,
			wantedReachesUrl: true,
		},
		{
			name:             "should block dns only traffic for steadybit.com",
			dnsPort:          53,
			hostname:         []string{"steadybit.com"},
			wantedReachable:  true,
			wantedReachesUrl: false,
		},
	}

	for _, tt := range tests {
		config := map[string]any{
			"duration": 10000,
			"dnsPort":  tt.dnsPort,
		}

		t.Run(tt.name, func(t *testing.T) {
			nginx.AssertIsReachable(t, true)
			nginx.AssertCanReach(t, "https://steadybit.com", true)

			action, err := e.RunAction(exthost.BaseActionID+".network_block_dns", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			nginx.AssertIsReachable(t, tt.wantedReachable)
			if tt.wantedReachesUrl {
				nginx.AssertCanReach(t, "https://steadybit.com", true)
			} else {
				nginx.AssertCannotReach(t, "https://steadybit.com", "Resolving timed out after")
			}

			require.NoError(t, action.Cancel())
			nginx.AssertIsReachable(t, true)
			nginx.AssertCanReach(t, "https://steadybit.com", true)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testNetworkDNSErrorInjection(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	nginx := e2e.Nginx{Minikube: m}
	err := nginx.Deploy("nginx-dns-inject")
	require.NoError(t, err, "failed to create pod")
	defer func() { _ = nginx.Delete() }()

	tests := []struct {
		name              string
		dnsErrorType      []string
		port              string
		hostname          []string
		wantResolution    bool
		unmatchedHostname string
	}{
		{
			name:           "should inject NXDOMAIN",
			dnsErrorType:   []string{"NXDOMAIN"},
			wantResolution: false,
		},
		{
			name:           "should inject SERVFAIL",
			dnsErrorType:   []string{"SERVFAIL"},
			wantResolution: false,
		},
		{
			name:           "should inject TIMEOUT",
			dnsErrorType:   []string{"TIMEOUT"},
			wantResolution: false,
		},
		{
			name:           "should not affect non-matching port range",
			dnsErrorType:   []string{"NXDOMAIN"},
			port:           "8888-9999",
			wantResolution: true,
		},
		{
			name:              "should only inject for matching hostname",
			dnsErrorType:      []string{"NXDOMAIN"},
			hostname:          []string{"steadybit.com"},
			wantResolution:    false,
			unmatchedHostname: "kubernetes.io",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := map[string]any{
				"duration":     10000,
				"dnsErrorType": tt.dnsErrorType,
			}
			if tt.port != "" {
				config["port"] = tt.port
			}
			if tt.hostname != nil {
				config["hostname"] = tt.hostname
			}

			action, err := e.RunAction(exthost.BaseActionID+".network_dns_error_injection", getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			e2e.Retry(t, 8, 500*time.Millisecond, func(r *e2e.R) {
				out, err := m.PodExec(nginx.Pod, "nginx", "nslookup", "steadybit.com")
				combined := out
				if err != nil {
					combined = fmt.Sprintf("%s %v", out, err)
				}
				if tt.wantResolution && err != nil {
					r.Failed = true
					_, _ = fmt.Fprintf(r.Log, "expected nslookup to succeed, but got: %s", combined)
				} else if !tt.wantResolution && err == nil {
					r.Failed = true
					_, _ = fmt.Fprintf(r.Log, "expected nslookup to fail, but succeeded: %s", combined)
				}
			})

			if tt.unmatchedHostname != "" {
				e2e.Retry(t, 8, 500*time.Millisecond, func(r *e2e.R) {
					out, err := m.PodExec(nginx.Pod, "nginx", "nslookup", tt.unmatchedHostname)
					if err != nil {
						r.Failed = true
						_, _ = fmt.Fprintf(r.Log, "expected nslookup of unmatched host %q to succeed, but got: %s %v", tt.unmatchedHostname, out, err)
					}
				})
			}

			require.NoError(t, action.Cancel())
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testFillDisk(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	pathToFill := "/filldisk"
	err := m.SshExec("sudo", "mkdir", "-p", pathToFill).Run()
	require.NoError(t, err)

	diskSpace, err := getDiskSpace(m, pathToFill)
	require.NoError(t, err)

	log.Info().Int64("capacity_mb", diskSpace.Capacity/1024).
		Int64("used_mb", diskSpace.Used/1024).
		Int64("available_mb", diskSpace.Available/1024).
		Int64("used_percent", diskSpace.Used*100/diskSpace.Capacity).
		Int64("available_percent", diskSpace.Available*100/diskSpace.Capacity).
		Msg("Disk space before fill-disk tests")

	twoGbExtraAsLeft := (diskSpace.Available - (2 * 1024 * 1024)) / 1024
	twoGbExtraAsPercent := ((2 * 1024 * 1024) + diskSpace.Used) * 100 / diskSpace.Capacity

	type testCase struct {
		name           string
		mode           diskfill.Mode
		size           int
		blockSize      int
		method         diskfill.Method
		wantedFileSize int64
		allowedDelta   int64
		wantedLog      *string
	}
	testCases := []testCase{
		{
			name:           "fill disk with percentage (fallocate)",
			mode:           diskfill.Percentage,
			size:           int(twoGbExtraAsPercent),
			blockSize:      64,
			method:         diskfill.AtOnce,
			wantedFileSize: 2 * 1024,
			allowedDelta:   diskSpace.Capacity / 1024 / 100, // allow 1% of total capacity, as the setting can't be more precise
		},
		{
			name:           "fill disk with megabytes to fill (fallocate)",
			mode:           diskfill.MBToFill,
			size:           4 * 1024, // 4GB
			blockSize:      0,
			method:         diskfill.AtOnce,
			wantedFileSize: 4 * 1024,
			allowedDelta:   0,
		},
		{
			name:           "fill disk with megabytes left (fallocate)",
			mode:           diskfill.MBLeft,
			size:           int(twoGbExtraAsLeft), // 4GB
			blockSize:      0,
			method:         diskfill.AtOnce,
			wantedFileSize: 2 * 1024,
			allowedDelta:   512,
		},
		{
			name:           "fill disk with percentage (dd)",
			mode:           diskfill.Percentage,
			size:           int(twoGbExtraAsPercent),
			blockSize:      64,
			method:         diskfill.OverTime,
			wantedFileSize: 2 * 1024,
			allowedDelta:   diskSpace.Capacity / 1024 / 100, // allow 1% of total capacity, as the setting can't be more precise
		},
		{
			name:           "fill disk with megabytes to fill (dd)",
			mode:           diskfill.MBToFill,
			size:           4 * 1024, // 4GB
			blockSize:      4,
			method:         diskfill.OverTime,
			wantedFileSize: 4 * 1024,
			allowedDelta:   0,
		},
		{
			name:           "fill disk with megabytes left (dd)",
			mode:           diskfill.MBLeft,
			size:           int(twoGbExtraAsLeft),
			blockSize:      16,
			method:         diskfill.OverTime,
			wantedFileSize: 2 * 1024,
			allowedDelta:   512,
		},
		{
			name:           "fill disk with bigger blocksize (dd)",
			mode:           diskfill.MBToFill,
			size:           4 * 1024, // 4GB
			blockSize:      6 * 1024,
			method:         diskfill.OverTime,
			wantedFileSize: 4 * 1024,
			allowedDelta:   512,
		},
		{
			name:           "fill disk with noop because disk is already full (fallocate)",
			mode:           diskfill.Percentage,
			size:           5,
			blockSize:      5,
			method:         diskfill.AtOnce,
			wantedFileSize: 4 * 1024,
			allowedDelta:   -1,
			wantedLog:      new("disk is already filled up to"),
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			config := map[string]any{
				"duration":  60_000,
				"path":      pathToFill,
				"size":      tt.size,
				"mode":      string(tt.mode),
				"blocksize": tt.blockSize,
				"method":    string(tt.method),
			}
			action, err := e.RunAction(fmt.Sprintf("%s.fill_disk", exthost.BaseActionID), getTarget(m), config, defaultExecutionContext)
			defer func() {
				_ = action.Cancel()
				_ = m.SshExec("sudo", "rm", "-f", path.Join(pathToFill, "*")).Run()
			}()
			require.NoError(t, err)

			if tt.allowedDelta >= 0 {
				assertHeldFillSize(t, m, tt.wantedFileSize, tt.allowedDelta)
			}

			if tt.wantedLog != nil {
				e2e.AssertLogContains(t, m, e.Pod, *tt.wantedLog)
			}

			require.NoError(t, action.Cancel())

			if tt.method == diskfill.OverTime {
				e2e.AssertProcessNOTRunningInContainer(t, m, e.Pod, "extension", "dd")
			} else {
				e2e.AssertProcessNOTRunningInContainer(t, m, e.Pod, "extension", "fallocate")
			}

			requireNoHeldFill(t, m)
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func testFillDiskInvalidPath(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	t.Run("non-existent path", func(t *testing.T) {
		config := map[string]any{
			"duration":  30000,
			"path":      "/non-existent-path-host",
			"size":      100,
			"mode":      string(diskfill.MBToFill),
			"blocksize": 5,
			"method":    string(diskfill.AtOnce),
		}

		_, err := e.RunAction(fmt.Sprintf("%s.fill_disk", exthost.BaseActionID), getTarget(m), config, defaultExecutionContext)
		require.Error(t, err)
		require.ErrorContains(t, err, "is not accessible")
	})

	t.Run("read-only filesystem", func(t *testing.T) {
		mountPath := "/readonly-test-mount"
		require.NoError(t, m.SshExec("sudo", "mkdir", "-p", mountPath).Run())
		require.NoError(t, m.SshExec("sudo", "mount", "-t", "tmpfs", "-o", "ro", "tmpfs", mountPath).Run())
		defer func() {
			_ = m.SshExec("sudo", "umount", mountPath).Run()
			_ = m.SshExec("sudo", "rmdir", mountPath).Run()
		}()

		config := map[string]any{
			"duration":  30000,
			"path":      mountPath,
			"size":      100,
			"mode":      string(diskfill.MBToFill),
			"blocksize": 5,
			"method":    string(diskfill.AtOnce),
		}

		_, err := e.RunAction(fmt.Sprintf("%s.fill_disk", exthost.BaseActionID), getTarget(m), config, defaultExecutionContext)
		require.Error(t, err)
		require.ErrorContains(t, err, "does not exist or is not writable")
	})

	requireAllSidecarsCleanedUp(t, m, e)
}

func getDiskSpace(m *e2e.Minikube, pathToFill string) (diskfill.DiskUsage, error) {
	dfOutput, err := runInMinikube(m, "df", "--sync", "-k", "--output=source,target,fstype,file,size,avail,used", pathToFill)
	if err != nil {
		return diskfill.DiskUsage{}, err
	}

	return diskfill.CalculateDiskUsage(bytes.NewReader(dfOutput))
}

func testStressCombined(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	memConfig := map[string]any{
		"duration":      10_000,
		"percentage":    1,
		"failOnOomKill": false,
	}
	memAction, err := e.RunAction(fmt.Sprintf("%s.stress-mem", exthost.BaseActionID), getTarget(m), memConfig, defaultExecutionContext)
	defer func() { _ = memAction.Cancel() }()
	require.NoError(t, err)

	cpuConfig := map[string]any{
		"duration": 10_000,
		"workers":  0,
		"cpuLoad":  50,
	}
	cpuAction, err := e.RunAction(fmt.Sprintf("%s.stress-cpu", exthost.BaseActionID), getTarget(m), cpuConfig, defaultExecutionContext)
	defer func() { _ = cpuAction.Cancel() }()
	require.NoError(t, err)

	e2e.AssertProcessRunningInContainer(t, m, e.Pod, "extension", "stress-ng", true)

	require.NoError(t, memAction.Wait())
	require.NoError(t, cpuAction.Wait())

	e2e.AssertProcessNOTRunningInContainer(t, m, e.Pod, "extension", "stress-ng")

	requireAllSidecarsCleanedUp(t, m, e)
}

func testFillDiskFreedWhenExtensionKilled(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	pathToFill := "/filldisk"
	require.NoError(t, m.SshExec("sudo", "mkdir", "-p", pathToFill).Run())
	config := map[string]any{
		"duration":  600_000,
		"path":      pathToFill,
		"size":      1024,
		"mode":      string(diskfill.MBToFill),
		"blocksize": 0,
		"method":    string(diskfill.AtOnce),
	}
	action, err := e.RunAction(fmt.Sprintf("%s.fill_disk", exthost.BaseActionID), getTarget(m), config, defaultExecutionContext)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, e.ResetConfig())
		_ = action.Cancel()
	}()
	assertHeldFillSize(t, m, 1024, 0)

	// the kill drops the extension's in-memory coverage counters, collect them first
	e2e.CollectCoverage(m, e)
	_, err = runInMinikube(m, "sudo pkill -9 -x extension")
	require.NoError(t, err)

	requireNoHeldFill(t, m)
}

// heldFillSizes returns the sizes of the unlinked disk-fill files held open on the node.
func heldFillSizes(m *e2e.Minikube) ([]int64, error) {
	out, err := runInMinikube(m, `sudo find /proc/[0-9]*/fd -lname "*/disk-fill (deleted)" -exec stat -L -c %s {} + 2>/dev/null; true`)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, out)
	}
	var sizes []int64
	for _, field := range strings.Fields(string(out)) {
		size, err := strconv.ParseInt(field, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unexpected output: %s", out)
		}
		sizes = append(sizes, size)
	}
	return sizes, nil
}

func requireNoHeldFill(t *testing.T, m *e2e.Minikube) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		sizes, err := heldFillSizes(m)
		require.NoError(c, err)
		assert.Empty(c, sizes, "disk-fill file still held open")
	}, 30*time.Second, 500*time.Millisecond)
}

func assertHeldFillSize(t *testing.T, m *e2e.Minikube, wantedSizeInMb int64, allowedDeltaInMb int64) {
	t.Helper()
	sizeInBytes := wantedSizeInMb * 1024 * 1024
	allowedDeltaInBytes := allowedDeltaInMb * 1024 * 1024
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	message := ""
	for {
		select {
		case <-ctx.Done():
			assert.Fail(t, "file has not the expected size", message)
			return

		case <-time.After(200 * time.Millisecond):
			if sizes, err := heldFillSizes(m); err != nil {
				message = err.Error()
			} else if len(sizes) == 0 {
				message = "no disk-fill file held open"
			} else {
				fileSize := slices.Max(sizes)
				var actualDelta int64
				if fileSize < sizeInBytes {
					actualDelta = sizeInBytes - fileSize
				} else {
					actualDelta = fileSize - sizeInBytes
				}
				if actualDelta <= allowedDeltaInBytes {
					return
				} else {
					message = fmt.Sprintf("file size is %s, wanted %s, delta of %s exceeds allowed delta of %s", prettyBytes(fileSize), prettyBytes(sizeInBytes), prettyBytes(actualDelta), prettyBytes(allowedDeltaInBytes))
				}
			}
		}
	}
}

func prettyBytes(b int64) string {
	const unit = 1024
	sign := ""
	if b < 0 {
		b = -b
		sign = "-"
	}

	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%s%.1f %ciB", sign, float64(b)/float64(div), "KMGTPE"[exp])
}

func testNetworkDelayAndBandwidthOnSameContainer(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	configDelay := map[string]any{
		"duration":     10000,
		"networkDelay": 200,
	}
	actionDelay, err := e.RunAction(fmt.Sprintf("%s.network_delay", exthost.BaseActionID), getTarget(m), configDelay, defaultExecutionContext)
	defer func() { _ = actionDelay.Cancel() }()
	require.NoError(t, err)

	configLimit := map[string]any{
		"duration":  10000,
		"bandwidth": "200mbit",
	}
	actionLimit, err2 := e.RunAction(fmt.Sprintf("%s.network_bandwidth", exthost.BaseActionID), getTarget(m), configLimit, defaultExecutionContext)
	defer func() { _ = actionLimit.Cancel() }()
	require.ErrorContains(t, err2, "running multiple network attacks at the same time on the same network namespace is not supported")

	requireAllSidecarsCleanedUp(t, m, e)
}

func testFillMemory(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	tests := []struct {
		name          string
		failOnOomKill bool
		performKill   bool
		wantedErr     *string
	}{
		{
			name:          "should perform successfully",
			failOnOomKill: false,
			performKill:   false,
			wantedErr:     nil,
		}, {
			name:          "should fail on oom kill",
			failOnOomKill: true,
			performKill:   true,
			wantedErr:     new("signal: killed"),
		}, {
			name:          "should not fail on oom kill",
			failOnOomKill: false,
			performKill:   true,
			wantedErr:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := map[string]any{
				"duration":      10000,
				"size":          80,
				"unit":          "%",
				"mode":          "usage",
				"failOnOomKill": tt.failOnOomKill,
			}

			action, err := e.RunAction(fmt.Sprintf("%s.fill_mem", exthost.BaseActionID), getTarget(m), config, defaultExecutionContext)
			defer func() { _ = action.Cancel() }()
			require.NoError(t, err)

			e2e.AssertProcessRunningInContainer(t, m, e.Pod, "extension", "memfill", true)

			if tt.performKill {
				println("performing kill")
				require.NoError(t, m.SshExec("sudo pkill -9 memfill").Run())
			}

			if tt.wantedErr == nil {
				require.NoError(t, action.Cancel())
			} else {
				err := action.Wait()
				require.ErrorContains(t, err, *tt.wantedErr)
			}
			e2e.AssertProcessNOTRunningInContainer(t, m, e.Pod, "extension", "memfill")
		})
	}
	requireAllSidecarsCleanedUp(t, m, e)
}

func runInMinikube(m *e2e.Minikube, arg ...string) ([]byte, error) {
	cmd := m.SshExec(arg...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.CombinedOutput()
}

func requireAllSidecarsCleanedUp(t *testing.T, m *e2e.Minikube, e *e2e.Extension) {
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		out, err := m.PodExec(e.Pod, "extension", "ls", "/run/steadybit/runc")
		if strings.Contains(out, "No such file or directory") {
			return
		}
		require.NoError(t, err)
		space := strings.TrimSpace(out)
		require.Empty(t, space, "no sidecar directories must be present")
	}, 30*time.Second, 1*time.Second)
}

func getMinikubeOptions() e2e.MinikubeOpts {
	mOpts := e2e.DefaultMinikubeOpts().WithRuntimes(e2e.RuntimeDocker)
	if exec.Command("kvm-ok").Run() != nil {
		log.Info().Msg("KVM is not available, using docker driver")
		mOpts = mOpts.WithDriver("docker")
	} else {
		log.Info().Msg("KVM is available, using kvm2 driver")
		mOpts = mOpts.WithDriver("kvm2")
	}
	return mOpts
}

func getCIDRsFor(s string, maskLen int) (cidrs []string) {
	ips, _ := net.LookupIP(s)
	for _, p := range ips {
		cidr := net.IPNet{IP: p.To4(), Mask: net.CIDRMask(maskLen, 32)}
		cidrs = append(cidrs, cidr.String())
	}
	return
}

func generateRestrictedEndpoints(count int) []action_kit_api.RestrictedEndpoint {
	address := net.IPv4(192, 168, 0, 1)
	result := make([]action_kit_api.RestrictedEndpoint, 0, count)

	for range count {
		result = append(result, action_kit_api.RestrictedEndpoint{
			Cidr:    fmt.Sprintf("%s/32", address.String()),
			PortMin: 8085,
			PortMax: 8086,
		})
		incrementIP(address, len(address)-1)
	}

	return result
}

func incrementIP(a net.IP, idx int) {
	if idx < 0 || idx >= len(a) {
		return
	}

	if idx == len(a)-1 && a[idx] >= 254 {
		a[idx] = 1
		incrementIP(a, idx-1)
	} else if a[idx] == 255 {
		a[idx] = 0
		incrementIP(a, idx-1)
	} else {
		a[idx]++
	}
}
