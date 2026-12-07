// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2025 Steadybit GmbH

package exthost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
		hostname        string
		panicValue      *string
		wantErr         string
		wantWarnMessage string
	}{
		{
			name:            "warns when the host will reboot",
			hostname:        "myhostname",
			panicValue:      new("10\n"),
			wantWarnMessage: "kernel.panic is set to 10 seconds. The host will automatically reboot after the kernel panic.",
		},
		{
			name:            "warns when the host will stay down",
			hostname:        "myhostname",
			panicValue:      new("0\n"),
			wantWarnMessage: "kernel.panic is set to 0; the host will not reboot after the kernel panic.",
		},
		{
			name:       "rejects a non-integer panic timeout",
			hostname:   "myhostname",
			panicValue: new("soon\n"),
			wantErr:    `Invalid integer value "soon"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			action := &KernelPanicAction{panicTimeoutPath: filepath.Join(t.TempDir(), "panic")}
			if tt.panicValue != nil {
				require.NoError(t, os.WriteFile(action.panicTimeoutPath, []byte(*tt.panicValue), 0o600))
			}

			attributes := map[string][]string{}
			if tt.hostname != "" {
				attributes["host.hostname"] = []string{tt.hostname}
			}
			result, err := action.Prepare(context.Background(), &KernelPanicState{}, action_kit_api.PrepareActionRequestBody{
				Target: new(action_kit_api.Target{Attributes: attributes}),
			})

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, result.Messages)
			require.Len(t, *result.Messages, 1)
			assert.Equal(t, tt.wantWarnMessage, (*result.Messages)[0].Message)
			assert.Equal(t, action_kit_api.Warn, *(*result.Messages)[0].Level)
		})
	}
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

func TestKernelPanicAction_Status_DelaysTrigger(t *testing.T) {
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

	state := &KernelPanicState{PanicTimeout: 10}
	result, err := action.Status(context.Background(), state)

	require.NoError(t, err)
	assert.False(t, result.Completed)
	assert.True(t, state.Scheduled)
	assert.Nil(t, result.Messages)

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

	completed, err := action.Status(context.Background(), state)
	require.NoError(t, err)
	assert.True(t, completed.Completed)
	require.NotNil(t, completed.Messages)
	assert.Equal(t, "kernel.panic is 10", (*completed.Messages)[0].Message)
	assert.Equal(t, kernelPanicLogType, *(*completed.Messages)[0].Type)
	assert.Equal(t, "10", (*(*completed.Messages)[0].Fields)["kernel.panic"])
	assert.Nil(t, (*completed.Messages)[0].Timestamp)
}

func TestKernelPanicAction_Status_ReturnsBeforeTrigger(t *testing.T) {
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
		result, err := action.Status(context.Background(), &KernelPanicState{})
		assert.NoError(t, err)
		assert.False(t, result.Completed)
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
		t.Fatal("Status blocked until the kernel panic was triggered")
	}

	close(release)
	select {
	case <-triggered:
	case <-time.After(time.Second):
		t.Fatal("kernel panic was not triggered after the delay")
	}
}
