// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Steadybit GmbH

package exthost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/steadybit/action-kit/go/action_kit_api/v2"
	"github.com/steadybit/action-kit/go/action_kit_commons/utils"
	"github.com/steadybit/action-kit/go/action_kit_sdk"
	extension_kit "github.com/steadybit/extension-kit"
	"github.com/steadybit/extension-kit/extbuild"
	"github.com/steadybit/extension-kit/extutil"
)

type KernelPanicAction struct {
	panicTimeoutPath string
	triggerDelay     time.Duration
	sleep            func(time.Duration)
	setPanicTimeout  func(ctx context.Context, seconds int) error
	checkWritable    func(ctx context.Context, paths ...string) error
	triggerCommand   func(ctx context.Context) error
}

type KernelPanicState struct {
	// PanicTimeout is the kernel.panic the host reboots with: the host's own value, or RebootAfter when set.
	PanicTimeout int `json:"panicTimeout"`
	// RebootAfter is the kernel.panic Start sets before the panic, in seconds; 0 keeps the host's setting.
	RebootAfter int `json:"rebootAfter"`
	// HostPanicTimeout is the host's own kernel.panic, restored when the panic can't be triggered after RebootAfter was set.
	HostPanicTimeout int `json:"hostPanicTimeout"`
	// Hostname names the host in the log, so a run attacking several hosts shows which one each line is about.
	Hostname string `json:"hostname"`
}

const kernelPanicLogType = "KERNEL_PANIC"

// Parameter labels, also used in the Prepare failure that points to them.
const (
	rebootAfterLabel        = "Force reboot after"
	allowWithoutRebootLabel = "Allow host to stay down"
)

var _ action_kit_sdk.Action[KernelPanicState] = (*KernelPanicAction)(nil)

func NewKernelPanicAction() action_kit_sdk.Action[KernelPanicState] {
	return &KernelPanicAction{
		panicTimeoutPath: "/proc/sys/kernel/panic",
		triggerDelay:     3 * time.Second,
		sleep:            time.Sleep,
		setPanicTimeout: func(ctx context.Context, seconds int) error {
			return utils.RootCommandContext(ctx, "nsenter", "-t", "1", "-m", "--", "sh", "-c", fmt.Sprintf("echo %d > /proc/sys/kernel/panic", seconds)).Run()
		},
		triggerCommand: func(ctx context.Context) error {
			return utils.RootCommandContext(ctx, "nsenter", "-t", "1", "-m", "--", "sh", "-c", "echo c > /proc/sysrq-trigger").Run()
		},
		checkWritable: checkHostPathsWritable,
	}
}

// checkHostPathsWritable runs like the trigger (nsenter, then the host's sh), so it fails for the same reasons, without writing anything.
func checkHostPathsWritable(ctx context.Context, paths ...string) error {
	script := `for f in "$@"; do [ -w "$f" ] || { echo "$f isn't writable" >&2; exit 1; }; done`
	args := append([]string{"-t", "1", "-m", "--", "sh", "-c", script, "sh"}, paths...)
	out, err := utils.RootCommandContext(ctx, "nsenter", args...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return errors.New(msg)
		}
		return err
	}
	return nil
}

func (a *KernelPanicAction) NewEmptyState() KernelPanicState {
	return KernelPanicState{}
}

func (a *KernelPanicAction) Describe() action_kit_api.ActionDescription {
	return action_kit_api.ActionDescription{
		Id:          fmt.Sprintf("%s.kernel_panic", BaseActionID),
		Label:       "Trigger kernel panic",
		Description: "Triggers a kernel panic that crashes the host and can't be rolled back.",
		Version:     extbuild.GetSemverVersionStringOrUnknown(),
		Icon:        new(kernelPanicIcon),
		Hint: &action_kit_api.ActionHint{
			Type:    action_kit_api.HintWarning,
			Content: "The host crashes at once and the attack can't be rolled back. Whether the host comes back on its own depends on `kernel.panic`: with `0` it stays down until it's restarted from outside.",
		},
		TargetSelection: new(action_kit_api.TargetSelection{
			TargetType:         targetID,
			SelectionTemplates: &targetSelectionTemplates,
		}),
		Technology:  new("Linux Host"),
		Category:    new("State"),
		Kind:        action_kit_api.Attack,
		TimeControl: action_kit_api.TimeControlInstantaneous,
		Widgets: new([]action_kit_api.Widget{
			action_kit_api.LogWidget{
				Type:    action_kit_api.ComSteadybitWidgetLog,
				Title:   "Kernel panic",
				LogType: kernelPanicLogType,
			},
		}),
		Parameters: []action_kit_api.ActionParameter{
			{
				Name:          "rebootAfter",
				Label:         rebootAfterLabel,
				Description:   new("Reboots the host this long after the panic, for this attack only. This can hide a host that stays down after a real panic. Leave empty to keep the host's setting."),
				Type:          action_kit_api.ActionParameterTypeDuration,
				DurationUnits: new([]action_kit_api.DurationUnit{action_kit_api.DurationUnitSeconds, action_kit_api.DurationUnitMinutes}),
				MinValue:      new(0),
				Required:      new(false),
				Order:         new(1),
			},
			{
				Name:         "allowWithoutReboot",
				Label:        allowWithoutRebootLabel,
				Description:  new("Only matters if \"" + rebootAfterLabel + "\" is empty. A host whose `kernel.panic` is `0` stays down after the panic until someone restarts it. The attack skips such hosts unless this is on."),
				Type:         action_kit_api.ActionParameterTypeBoolean,
				DefaultValue: new("false"),
				Required:     new(true),
				Order:        new(2),
			},
		},
	}
}

func (a *KernelPanicAction) Prepare(ctx context.Context, state *KernelPanicState, request action_kit_api.PrepareActionRequestBody) (*action_kit_api.PrepareResult, error) {
	hostname, err := CheckTargetHostname(request.Target.Attributes)
	if err != nil {
		return nil, err
	}
	state.Hostname = *hostname

	raw, err := os.ReadFile(a.panicTimeoutPath)
	if err != nil {
		return nil, extension_kit.ToError(fmt.Sprintf("Failed to read %s", a.panicTimeoutPath), err)
	}

	valStr := strings.TrimSpace(string(raw))
	panicTimeout, err := strconv.Atoi(valStr)
	if err != nil {
		return nil, extension_kit.ToError(fmt.Sprintf("Invalid integer value %q in %s", valStr, a.panicTimeoutPath), err)
	}

	state.HostPanicTimeout = panicTimeout

	// kernel.panic is in seconds; round a sub-second duration up so it doesn't become 0 (no reboot).
	rebootAfter := int((extutil.ToInt64(request.Config["rebootAfter"]) + 999) / 1000)
	if rebootAfter > 0 {
		panicTimeout = rebootAfter
	}
	state.PanicTimeout = panicTimeout
	state.RebootAfter = rebootAfter

	if kitErr := checkHostReboots(panicTimeout, extutil.ToBool(request.Config["allowWithoutReboot"])); kitErr != nil {
		return &action_kit_api.PrepareResult{Error: kitErr}, nil
	}
	if kitErr := a.checkTriggerPossible(ctx, rebootAfter > 0); kitErr != nil {
		return &action_kit_api.PrepareResult{Error: kitErr}, nil
	}

	var message string
	switch {
	case rebootAfter > 0:
		message = fmt.Sprintf("kernel.panic is set to %d before the kernel panic, so the host reboots on its own %d seconds after it.", rebootAfter, rebootAfter)
	case panicTimeout > 0:
		message = fmt.Sprintf("kernel.panic is set to %d, so the host reboots on its own %d seconds after the kernel panic.", panicTimeout, panicTimeout)
	case panicTimeout == 0:
		message = "kernel.panic is set to 0, so the host won't reboot on its own after the kernel panic."
	default:
		message = fmt.Sprintf("kernel.panic is set to %d, so the host reboots right after the kernel panic.", panicTimeout)
	}

	return &action_kit_api.PrepareResult{
		Messages: new([]action_kit_api.Message{
			{
				Level:   new(action_kit_api.Warn),
				Message: message,
			},
		}),
	}, nil
}

// checkHostReboots fails the step when the host wouldn't come back after the panic, unless that's explicitly allowed.
func checkHostReboots(panicTimeout int, allowWithoutReboot bool) *action_kit_api.ActionKitError {
	if panicTimeout != 0 || allowWithoutReboot {
		return nil
	}
	return &action_kit_api.ActionKitError{
		Title:  "Host wouldn't reboot after the kernel panic",
		Detail: new(fmt.Sprintf("kernel.panic is 0 on this host. Set %q, or turn on %q.", rebootAfterLabel, allowWithoutRebootLabel)),
		Status: new(action_kit_api.Failed),
	}
}

// checkTriggerPossible fails the step when Start couldn't trigger the panic, or couldn't set the reboot delay.
func (a *KernelPanicAction) checkTriggerPossible(ctx context.Context, setsRebootDelay bool) *action_kit_api.ActionKitError {
	paths := []string{"/proc/sysrq-trigger"}
	if setsRebootDelay {
		paths = append(paths, "/proc/sys/kernel/panic")
	}
	if err := a.checkWritable(ctx, paths...); err != nil {
		return &action_kit_api.ActionKitError{
			Title:  "Can't trigger a kernel panic on this host",
			Detail: new(fmt.Sprintf("%s. The extension needs access to the host's processes (hostPID), the capabilities listed in the README, and a shell on the host.", err)),
		}
	}
	return nil
}

// Start schedules the kernel panic after triggerDelay, so the result reaches the agent before the host goes down.
// A reboot delay is set first, synchronously, so the step fails instead of panicking a host that wouldn't come back.
func (a *KernelPanicAction) Start(ctx context.Context, state *KernelPanicState) (*action_kit_api.StartResult, error) {
	if state.RebootAfter > 0 {
		if err := a.setPanicTimeout(ctx, state.RebootAfter); err != nil {
			return nil, extension_kit.ToError(fmt.Sprintf("Failed to set kernel.panic to %d", state.RebootAfter), err)
		}
	}

	log.Info().Msg("Scheduling kernel panic via /proc/sysrq-trigger")
	// Copied, so the goroutine doesn't read the state after Start returned.
	rebootAfter, hostPanicTimeout := state.RebootAfter, state.HostPanicTimeout
	go func() {
		a.sleep(a.triggerDelay)
		if err := a.triggerCommand(context.Background()); err != nil {
			log.Err(err).Msg("Failed to trigger kernel panic")
			a.restorePanicTimeout(rebootAfter, hostPanicTimeout)
		}
	}()

	return &action_kit_api.StartResult{
		Messages: kernelPanicMessages(state.Hostname, state.PanicTimeout),
	}, nil
}

// restorePanicTimeout puts the host's kernel.panic back when Start changed it but the panic didn't happen,
// so the host doesn't keep the experiment's reboot delay until its next reboot.
func (a *KernelPanicAction) restorePanicTimeout(rebootAfter, hostPanicTimeout int) {
	if rebootAfter <= 0 {
		return
	}
	if err := a.setPanicTimeout(context.Background(), hostPanicTimeout); err != nil {
		log.Err(err).Msgf("Failed to restore kernel.panic to %d", hostPanicTimeout)
	}
}

// kernelPanicMessages says what happens to the host. Start only schedules the panic, so it says "scheduled", not "triggered".
func kernelPanicMessages(hostname string, panicTimeout int) *[]action_kit_api.Message {
	var message string
	switch {
	case panicTimeout > 0:
		message = fmt.Sprintf("Kernel panic scheduled on %s. The host reboots on its own %d seconds after it.", hostname, panicTimeout)
	case panicTimeout == 0:
		message = fmt.Sprintf("Kernel panic scheduled on %s. The host won't reboot on its own.", hostname)
	default:
		message = fmt.Sprintf("Kernel panic scheduled on %s. The host reboots right after it.", hostname)
	}

	return &[]action_kit_api.Message{
		{
			Level:   new(action_kit_api.Info),
			Type:    new(kernelPanicLogType),
			Message: message,
			Fields: new(action_kit_api.MessageFields{
				"host":         hostname,
				"kernel.panic": strconv.Itoa(panicTimeout),
			}),
		},
	}
}
