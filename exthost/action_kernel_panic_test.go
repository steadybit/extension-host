// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Steadybit GmbH

package exthost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/steadybit/action-kit/go/action_kit_api/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKernelPanicAction_Prepare(t *testing.T) {
	origHostname := osHostname
	t.Cleanup(func() { osHostname = origHostname })
	osHostname = func() (string, error) {
		return "myhostname", nil
	}

	tests := []struct {
		name            string
		panicValue      *string
		config          map[string]any
		wantErr         string
		wantFailure     string
		wantWarnMessage string
		wantState       KernelPanicState
		checkErr        error
		wantChecked     []string
	}{
		{
			name:            "warns when the host will reboot",
			panicValue:      new("10\n"),
			wantWarnMessage: "kernel.panic is set to 10, so the host reboots on its own 10 seconds after the kernel panic.",
			wantState:       KernelPanicState{PanicTimeout: 10, HostPanicTimeout: 10, Hostname: "myhostname"},
		},
		{
			name:        "fails when the host won't reboot",
			panicValue:  new("0\n"),
			wantFailure: "Host wouldn't reboot after the kernel panic",
		},
		{
			name:            "warns when the host will stay down and that's allowed",
			panicValue:      new("0\n"),
			config:          map[string]any{"allowWithoutReboot": true},
			wantWarnMessage: "kernel.panic is set to 0, so the host won't reboot on its own after the kernel panic.",
			wantState:       KernelPanicState{Hostname: "myhostname"},
		},
		{
			name:            "sets a reboot delay on a host that won't reboot",
			panicValue:      new("0\n"),
			config:          map[string]any{"rebootAfter": 30000},
			wantWarnMessage: "kernel.panic is set to 30 before the kernel panic, so the host reboots on its own 30 seconds after it.",
			wantState:       KernelPanicState{PanicTimeout: 30, RebootAfter: 30, Hostname: "myhostname"},
			wantChecked:     []string{"/proc/sysrq-trigger", "/proc/sys/kernel/panic"},
		},
		{
			name:        "fails when the kernel panic can't be triggered",
			panicValue:  new("10\n"),
			checkErr:    errors.New("/proc/sysrq-trigger isn't writable"),
			wantFailure: "Can't trigger a kernel panic on this host",
		},
		{
			name:            "rounds a sub-second reboot delay up",
			panicValue:      new("0\n"),
			config:          map[string]any{"rebootAfter": 500},
			wantWarnMessage: "kernel.panic is set to 1 before the kernel panic, so the host reboots on its own 1 seconds after it.",
			wantState:       KernelPanicState{PanicTimeout: 1, RebootAfter: 1, Hostname: "myhostname"},
			wantChecked:     []string{"/proc/sysrq-trigger", "/proc/sys/kernel/panic"},
		},
		{
			name:            "warns when the host will reboot right away",
			panicValue:      new("-1\n"),
			wantWarnMessage: "kernel.panic is set to -1, so the host reboots right after the kernel panic.",
			wantState:       KernelPanicState{PanicTimeout: -1, HostPanicTimeout: -1, Hostname: "myhostname"},
		},
		{
			name:       "rejects a non-integer panic timeout",
			panicValue: new("soon\n"),
			wantErr:    `Invalid integer value "soon"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var checked []string
			action := &KernelPanicAction{
				panicTimeoutPath: filepath.Join(t.TempDir(), "panic"),
				checkWritable: func(_ context.Context, paths ...string) error {
					checked = paths
					return tt.checkErr
				},
			}
			if tt.panicValue != nil {
				require.NoError(t, os.WriteFile(action.panicTimeoutPath, []byte(*tt.panicValue), 0o600))
			}

			state := KernelPanicState{}
			result, err := action.Prepare(context.Background(), &state, action_kit_api.PrepareActionRequestBody{
				Target: new(action_kit_api.Target{Attributes: map[string][]string{"host.hostname": {"myhostname"}}}),
				Config: tt.config,
			})

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			if tt.wantFailure != "" {
				assertPrepareFailure(t, result, tt.wantFailure, tt.checkErr)
				return
			}
			wantChecked := tt.wantChecked
			if wantChecked == nil {
				wantChecked = []string{"/proc/sysrq-trigger"}
			}
			assert.Equal(t, wantChecked, checked)
			assert.Equal(t, tt.wantState, state)
			assertPrepareWarning(t, result, tt.wantWarnMessage)
		})
	}
}

// assertPrepareFailure checks that Prepare failed the step: with the check's error in the detail, or as Failed when the host wouldn't reboot.
func assertPrepareFailure(t *testing.T, result *action_kit_api.PrepareResult, wantTitle string, checkErr error) {
	t.Helper()
	require.NotNil(t, result.Error)
	assert.Equal(t, wantTitle, result.Error.Title)
	if checkErr != nil {
		assert.Contains(t, *result.Error.Detail, checkErr.Error())
	} else {
		assert.Equal(t, action_kit_api.Failed, *result.Error.Status)
	}
	assert.Nil(t, result.Messages)
}

// assertPrepareWarning checks that Prepare passed with a single warning.
func assertPrepareWarning(t *testing.T, result *action_kit_api.PrepareResult, wantMessage string) {
	t.Helper()
	assert.Nil(t, result.Error)
	require.NotNil(t, result.Messages)
	require.Len(t, *result.Messages, 1)
	assert.Equal(t, wantMessage, (*result.Messages)[0].Message)
	assert.Equal(t, action_kit_api.Warn, *(*result.Messages)[0].Level)
}

func TestKernelPanicAction_Prepare_MissingPanicFile(t *testing.T) {
	origHostname := osHostname
	t.Cleanup(func() { osHostname = origHostname })
	osHostname = func() (string, error) {
		return "myhostname", nil
	}

	action := &KernelPanicAction{panicTimeoutPath: filepath.Join(t.TempDir(), "missing")}
	_, err := action.Prepare(context.Background(), &KernelPanicState{}, action_kit_api.PrepareActionRequestBody{
		Target: new(action_kit_api.Target{Attributes: map[string][]string{
			"host.hostname": {"myhostname"},
		}}),
	})

	require.Error(t, err)
	assert.ErrorContains(t, err, "Failed to read")
}

func TestKernelPanicAction_Start_DelaysTrigger(t *testing.T) {
	slept := make(chan time.Duration, 1)
	triggered := make(chan struct{})
	action := &KernelPanicAction{
		triggerDelay: 3 * time.Second,
		sleep: func(d time.Duration) {
			slept <- d
		},
		triggerCommand: func(context.Context) error {
			close(triggered)
			return nil
		},
	}

	result, err := action.Start(context.Background(), &KernelPanicState{PanicTimeout: 10, Hostname: "node-3"})

	require.NoError(t, err)
	require.NotNil(t, result.Messages)
	assert.Equal(t, "Kernel panic scheduled on node-3. The host reboots on its own 10 seconds after it.", (*result.Messages)[0].Message)
	assert.Equal(t, kernelPanicLogType, *(*result.Messages)[0].Type)
	assert.Equal(t, "10", (*(*result.Messages)[0].Fields)["kernel.panic"])
	assert.Equal(t, "node-3", (*(*result.Messages)[0].Fields)["host"])
	assert.Nil(t, (*result.Messages)[0].Timestamp)

	select {
	case delay := <-slept:
		assert.Equal(t, 3*time.Second, delay)
	case <-time.After(time.Second):
		t.Fatal("kernel panic was not scheduled")
	}
	select {
	case <-triggered:
	case <-time.After(time.Second):
		t.Fatal("kernel panic was not triggered after the delay")
	}
}

func TestKernelPanicAction_Start_ReturnsBeforeTrigger(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	triggered := make(chan struct{})
	action := &KernelPanicAction{
		triggerDelay: 3 * time.Second,
		sleep: func(time.Duration) {
			close(started)
			<-release
		},
		triggerCommand: func(context.Context) error {
			close(triggered)
			return errors.New("sysrq unavailable")
		},
	}

	returned := make(chan struct{})
	go func() {
		_, err := action.Start(context.Background(), &KernelPanicState{})
		assert.NoError(t, err)
		close(returned)
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("delay did not start")
	}
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("Start blocked until the kernel panic was triggered")
	}

	close(release)
	select {
	case <-triggered:
	case <-time.After(time.Second):
		t.Fatal("kernel panic was not triggered after the delay")
	}
}

func TestKernelPanicAction_Start_SetsRebootDelayBeforeTrigger(t *testing.T) {
	var calls []string
	triggered := make(chan struct{})
	action := &KernelPanicAction{
		sleep: func(time.Duration) {},
		setPanicTimeout: func(_ context.Context, seconds int) error {
			calls = append(calls, fmt.Sprintf("set %d", seconds))
			return nil
		},
		triggerCommand: func(context.Context) error {
			close(triggered)
			return nil
		},
	}

	result, err := action.Start(context.Background(), &KernelPanicState{PanicTimeout: 30, RebootAfter: 30, Hostname: "node-3"})

	require.NoError(t, err)
	assert.Equal(t, []string{"set 30"}, calls)
	assert.Equal(t, "Kernel panic scheduled on node-3. The host reboots on its own 30 seconds after it.", (*result.Messages)[0].Message)
	select {
	case <-triggered:
	case <-time.After(time.Second):
		t.Fatal("kernel panic was not triggered after setting the reboot delay")
	}
}

func TestKernelPanicAction_Start_RestoresHostSettingWhenTriggerFails(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	restored := make(chan struct{})
	action := &KernelPanicAction{
		sleep: func(time.Duration) {},
		setPanicTimeout: func(_ context.Context, seconds int) error {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, fmt.Sprintf("set %d", seconds))
			if len(calls) == 2 {
				close(restored)
			}
			return nil
		},
		triggerCommand: func(context.Context) error {
			return errors.New("sysrq unavailable")
		},
	}

	_, err := action.Start(context.Background(), &KernelPanicState{PanicTimeout: 30, RebootAfter: 30, HostPanicTimeout: 0})

	require.NoError(t, err)
	select {
	case <-restored:
	case <-time.After(time.Second):
		t.Fatal("kernel.panic was not restored after the trigger failed")
	}
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"set 30", "set 0"}, calls)
}

func TestKernelPanicAction_Start_KeepsHostSetting(t *testing.T) {
	triggered := make(chan struct{})
	action := &KernelPanicAction{
		sleep: func(time.Duration) {},
		setPanicTimeout: func(context.Context, int) error {
			t.Error("kernel.panic must not be changed without a reboot delay")
			return nil
		},
		triggerCommand: func(context.Context) error {
			close(triggered)
			return nil
		},
	}

	_, err := action.Start(context.Background(), &KernelPanicState{PanicTimeout: 10})

	require.NoError(t, err)
	select {
	case <-triggered:
	case <-time.After(time.Second):
		t.Fatal("kernel panic was not triggered")
	}
}

func TestKernelPanicAction_Start_FailsWithoutTriggerWhenRebootDelayCantBeSet(t *testing.T) {
	action := &KernelPanicAction{
		sleep: func(time.Duration) {},
		setPanicTimeout: func(context.Context, int) error {
			return errors.New("read-only file system")
		},
		triggerCommand: func(context.Context) error {
			t.Error("kernel panic must not be triggered when the reboot delay couldn't be set")
			return nil
		},
	}

	_, err := action.Start(context.Background(), &KernelPanicState{PanicTimeout: 30, RebootAfter: 30})

	require.Error(t, err)
	assert.ErrorContains(t, err, "Failed to set kernel.panic to 30")
	time.Sleep(50 * time.Millisecond)
}

func TestKernelPanicMessages(t *testing.T) {
	tests := []struct {
		panicTimeout int
		want         string
	}{
		{10, "Kernel panic scheduled on node-3. The host reboots on its own 10 seconds after it."},
		{0, "Kernel panic scheduled on node-3. The host won't reboot on its own."},
		{-1, "Kernel panic scheduled on node-3. The host reboots right after it."},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.panicTimeout), func(t *testing.T) {
			messages := *kernelPanicMessages("node-3", tt.panicTimeout)
			require.Len(t, messages, 1)
			assert.Equal(t, tt.want, messages[0].Message)
			assert.Equal(t, strconv.Itoa(tt.panicTimeout), (*messages[0].Fields)["kernel.panic"])
			assert.Equal(t, "node-3", (*messages[0].Fields)["host"])
		})
	}
}

func TestKernelPanicAction_HostRebootsFailureNamesParameterLabels(t *testing.T) {
	kitErr := checkHostReboots(0, false)
	require.NotNil(t, kitErr)

	for _, p := range (&KernelPanicAction{}).Describe().Parameters {
		assert.Contains(t, *kitErr.Detail, strconv.Quote(p.Label), "parameter %s", p.Name)
	}
}
