package exthost

import (
	"context"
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
	triggerCommand   func(ctx context.Context) error
}

type KernelPanicState struct {
	PanicTimeout int  `json:"panicTimeout"`
	Scheduled    bool `json:"scheduled"`
}

const kernelPanicLogType = "KERNEL_PANIC"

var (
	_ action_kit_sdk.Action[KernelPanicState]           = (*KernelPanicAction)(nil)
	_ action_kit_sdk.ActionWithStatus[KernelPanicState] = (*KernelPanicAction)(nil)
)

func NewKernelPanicAction() action_kit_sdk.Action[KernelPanicState] {
	return &KernelPanicAction{
		panicTimeoutPath: "/proc/sys/kernel/panic",
		triggerDelay:     3 * time.Second,
		sleep:            time.Sleep,
		triggerCommand: func(ctx context.Context) error {
			return utils.RootCommandContext(ctx, "nsenter", "-t", "1", "-m", "--", "sh", "-c", "echo c > /proc/sysrq-trigger").Run()
		},
	}
}

func (a *KernelPanicAction) NewEmptyState() KernelPanicState {
	return KernelPanicState{}
}

func (a *KernelPanicAction) Describe() action_kit_api.ActionDescription {
	return action_kit_api.ActionDescription{
		Id:          fmt.Sprintf("%s.kernel_panic", BaseActionID),
		Label:       "Trigger Kernel Panic",
		Description: "Triggers a kernel panic on the target host",
		Version:     extbuild.GetSemverVersionStringOrUnknown(),
		TargetSelection: new(action_kit_api.TargetSelection{
			TargetType:         targetID,
			SelectionTemplates: &targetSelectionTemplates,
		}),
		Technology:  extutil.Ptr("Linux"),
		Category:    extutil.Ptr("Host"),
		Kind:        action_kit_api.Attack,
		TimeControl: action_kit_api.TimeControlInternal,
		Status: &action_kit_api.MutatingEndpointReferenceWithCallInterval{
			CallInterval: new("1s"),
		},
		Widgets: new([]action_kit_api.Widget{
			action_kit_api.LogWidget{
				Type:    action_kit_api.ComSteadybitWidgetLog,
				Title:   "Kernel panic",
				LogType: kernelPanicLogType,
			},
		}),
		Parameters: []action_kit_api.ActionParameter{},
	}
}

func (a *KernelPanicAction) Prepare(ctx context.Context, state *KernelPanicState, request action_kit_api.PrepareActionRequestBody) (*action_kit_api.PrepareResult, error) {
	if _, err := CheckTargetHostname(request.Target.Attributes); err != nil {
		return nil, err
	}

	raw, err := os.ReadFile(a.panicTimeoutPath)
	if err != nil {
		return nil, extension_kit.ToError(fmt.Sprintf("Failed to read %s", a.panicTimeoutPath), err)
	}

	valStr := strings.TrimSpace(string(raw))
	panicTimeout, err := strconv.Atoi(valStr)
	if err != nil {
		return nil, extension_kit.ToError(fmt.Sprintf("Invalid integer value %q in %s", valStr, a.panicTimeoutPath), err)
	}

	state.PanicTimeout = panicTimeout

	result := &action_kit_api.PrepareResult{}
	var message string
	if panicTimeout > 0 {
		message = fmt.Sprintf("kernel.panic is set to %d seconds. The host will automatically reboot after the kernel panic.", panicTimeout)
	} else if panicTimeout == 0 {
		message = "kernel.panic is set to 0; the host will not reboot after the kernel panic."
	}
	if message != "" {
		result.Messages = extutil.Ptr([]action_kit_api.Message{
			{
				Level:   extutil.Ptr(action_kit_api.Warn),
				Message: message,
			},
		})
	}

	return result, nil
}

func (a *KernelPanicAction) Start(context.Context, *KernelPanicState) (*action_kit_api.StartResult, error) {
	return nil, nil
}

func (a *KernelPanicAction) Status(_ context.Context, state *KernelPanicState) (*action_kit_api.StatusResult, error) {
	if !state.Scheduled {
		state.Scheduled = true
		log.Info().Msg("Scheduling kernel panic via /proc/sysrq-trigger")
		go func() {
			a.sleep(a.triggerDelay)
			if err := a.triggerCommand(context.Background()); err != nil {
				log.Err(err).Msg("Failed to trigger kernel panic")
			}
		}()
		return &action_kit_api.StatusResult{Completed: false}, nil
	}

	return &action_kit_api.StatusResult{
		Completed: true,
		Messages:  kernelPanicMessages(state.PanicTimeout),
	}, nil
}

func kernelPanicMessages(panicTimeout int) *[]action_kit_api.Message {
	return &[]action_kit_api.Message{
		{
			Level:   extutil.Ptr(action_kit_api.Info),
			Type:    extutil.Ptr(kernelPanicLogType),
			Message: fmt.Sprintf("kernel.panic is %d", panicTimeout),
			Fields: extutil.Ptr(action_kit_api.MessageFields{
				"kernel.panic": strconv.Itoa(panicTimeout),
			}),
		},
	}
}
