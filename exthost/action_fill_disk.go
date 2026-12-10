// Copyright 2025 steadybit GmbH. All rights reserved.

package exthost

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/steadybit/action-kit/go/action_kit_api/v2"
	"github.com/steadybit/action-kit/go/action_kit_commons/diskfill"
	"github.com/steadybit/action-kit/go/action_kit_commons/ociruntime"
	"github.com/steadybit/action-kit/go/action_kit_sdk"
	"github.com/steadybit/extension-host/config"
	extension_kit "github.com/steadybit/extension-kit"
	"github.com/steadybit/extension-kit/extbuild"
	"github.com/steadybit/extension-kit/extutil"
	"golang.org/x/sync/syncmap"
)

var ID = fmt.Sprintf("%s.fill_disk", BaseActionID)

type fillDiskAction struct {
	ociRuntime ociruntime.OciRuntime
	diskfills  syncmap.Map
}

type FillDiskActionState struct {
	ExecutionId  uuid.UUID
	Sidecar      diskfill.SidecarOpts
	FillDiskOpts diskfill.Opts
}

// Make sure fillDiskAction implements all required interfaces
var _ action_kit_sdk.Action[FillDiskActionState] = (*fillDiskAction)(nil)
var _ action_kit_sdk.ActionWithStop[FillDiskActionState] = (*fillDiskAction)(nil)
var _ action_kit_sdk.ActionWithStatus[FillDiskActionState] = (*fillDiskAction)(nil)

func NewFillDiskHostAction(r ociruntime.OciRuntime) action_kit_sdk.Action[FillDiskActionState] {
	return &fillDiskAction{
		ociRuntime: r,
	}
}

func (a *fillDiskAction) NewEmptyState() FillDiskActionState {
	return FillDiskActionState{}
}

func (a *fillDiskAction) Describe() action_kit_api.ActionDescription {
	return action_kit_api.ActionDescription{
		Id:          ID,
		Label:       "Fill disk",
		Description: "Fills the disk of the host for the given duration.",
		Version:     extbuild.GetSemverVersionStringOrUnknown(),
		Icon:        new(fillDiskIcon),
		TargetSelection: &action_kit_api.TargetSelection{
			TargetType:         targetID,
			SelectionTemplates: &targetSelectionTemplates,
		},
		Technology:  new("Linux host"),
		Category:    new("Resource"),
		Kind:        action_kit_api.Attack,
		TimeControl: action_kit_api.TimeControlExternal,
		Parameters: []action_kit_api.ActionParameter{
			{
				Name:         "duration",
				Label:        "Duration",
				Description:  new("How long should the disk be filled?"),
				Type:         action_kit_api.ActionParameterTypeDuration,
				DefaultValue: new("30s"),
				Required:     new(true),
				Order:        new(1),
			},
			{
				Name:         "mode",
				Label:        "Mode",
				Description:  new("Specify how to calculate the amount of disk space to fill."),
				Required:     new(true),
				Order:        new(2),
				DefaultValue: extutil.Ptr(string(diskfill.MBToFill)),
				Type:         action_kit_api.ActionParameterTypeString,
				Options: new([]action_kit_api.ParameterOption{
					action_kit_api.ExplicitParameterOption{
						Label: "Fill up to specified usage (in %)",
						Value: string(diskfill.Percentage),
					},
					action_kit_api.ExplicitParameterOption{
						Label: "Megabytes to write",
						Value: string(diskfill.MBToFill),
					},
					action_kit_api.ExplicitParameterOption{
						Label: "Megabytes to leave free on disk",
						Value: string(diskfill.MBLeft),
					},
				}),
			},
			{
				Name:         "size",
				Label:        "Fill value (depending on mode)",
				Description:  new("Depending on the mode, specify the percentage or megabytes to use."),
				Type:         action_kit_api.ActionParameterTypeInteger,
				DefaultValue: new("500"),
				Required:     new(true),
				Order:        new(3),
			},
			{
				Name:         "path",
				Label:        "File destination",
				Description:  new("Where to temporarily write the file for filling the disk. It will be cleaned up afterwards."),
				Type:         action_kit_api.ActionParameterTypeString,
				DefaultValue: new("/tmp"),
				Required:     new(true),
				Order:        new(4),
			},
			{
				Name:         "method",
				Label:        "Method used to fill disk",
				Description:  new("Should the disk be filled at once or over time?"),
				Required:     new(true),
				Order:        new(5),
				DefaultValue: new("AT_ONCE"),
				Type:         action_kit_api.ActionParameterTypeString,
				Advanced:     new(true),
				Group:        new(groupFillBehavior),
				Options: new([]action_kit_api.ParameterOption{
					action_kit_api.ExplicitParameterOption{
						Label: "At once (fallocate)",
						Value: string(diskfill.AtOnce),
					},
					action_kit_api.ExplicitParameterOption{
						Label: "Over time (dd)",
						Value: string(diskfill.OverTime),
					},
				}),
			},
			{
				Name:         "blocksize",
				// Deliberately "Over time" and not the full option label "Over time (dd)":
				// the tool name adds nothing here and only makes the label longer.
				Label:        "Block size in MB (only for method \"Over time\")",
				Description:  new("Define the block size for writing the file with the dd command. If the block size is larger than the fill value, the fill value will be used as block size."),
				Type:         action_kit_api.ActionParameterTypeInteger,
				DefaultValue: new("5"),
				Required:     new(true),
				Order:        new(6),
				MinValue:     new(1),
				MaxValue:     new(1024),
				Advanced:     new(true),
				Group:        new(groupFillBehavior),
			},
		},
	}
}

func fillDiskOpts(request action_kit_api.PrepareActionRequestBody) (diskfill.Opts, error) {
	opts := diskfill.Opts{
		TempPath: extutil.ToString(request.Config["path"]),
		Duration: time.Duration(extutil.ToInt64(request.Config["duration"])) * time.Millisecond,
	}

	opts.BlockSize = extutil.ToInt(request.Config["blocksize"])
	opts.Size = extutil.ToInt(request.Config["size"])
	switch request.Config["mode"] {
	case string(diskfill.Percentage):
		opts.Mode = diskfill.Percentage
	case string(diskfill.MBToFill):
		opts.Mode = diskfill.MBToFill
	case string(diskfill.MBLeft):
		opts.Mode = diskfill.MBLeft
	default:
		return opts, fmt.Errorf("invalid mode %s", request.Config["mode"])
	}

	switch request.Config["method"] {
	case string(diskfill.OverTime):
		opts.Method = diskfill.OverTime
	case string(diskfill.AtOnce):
		opts.Method = diskfill.AtOnce
	default:
		return opts, fmt.Errorf("invalid method %s", request.Config["method"])
	}

	return opts, nil
}

func (a *fillDiskAction) Prepare(ctx context.Context, state *FillDiskActionState, request action_kit_api.PrepareActionRequestBody) (*action_kit_api.PrepareResult, error) {
	if _, err := CheckTargetHostname(request.Target.Attributes); err != nil {
		return nil, err
	}

	opts, err := fillDiskOpts(request)
	if err != nil {
		return nil, err
	}

	initProcess, err := ociruntime.ReadLinuxProcessInfo(ctx, 1, specs.PIDNamespace)
	if err != nil {
		return nil, extension_kit.ToError("Failed to prepare fill disk settings", err)
	}

	state.Sidecar = diskfill.SidecarOpts{
		TargetProcess: initProcess,
		Id:            fmt.Sprintf("%s-host", request.ExecutionId.String()[24:]),
	}
	state.FillDiskOpts = opts
	state.ExecutionId = request.ExecutionId

	if config.Config.DisableRunc {
		if err := diskfill.CheckPathWritableProcess(ctx, opts.TempPath); err != nil {
			return nil, extension_kit.ToError(err.Error(), nil)
		}
	} else {
		if err := diskfill.CheckPathWritableRunc(ctx, a.ociRuntime, state.Sidecar, opts.TempPath); err != nil {
			return nil, extension_kit.ToError(err.Error(), nil)
		}
	}

	return nil, nil
}

func (a *fillDiskAction) diskfill(ctx context.Context, sidecar diskfill.SidecarOpts, opts diskfill.Opts) (diskfill.Diskfill, error) {
	if config.Config.DisableRunc {
		return diskfill.NewDiskfillProcess(ctx, opts)
	}

	return diskfill.NewDiskfillRunc(ctx, a.ociRuntime, sidecar, opts)
}

func (a *fillDiskAction) Start(ctx context.Context, state *FillDiskActionState) (*action_kit_api.StartResult, error) {
	diskFill, err := a.diskfill(ctx, state.Sidecar, state.FillDiskOpts)
	if err != nil {
		return nil, extension_kit.ToError("Failed to prepare fill disk on host", err)
	}

	a.diskfills.Store(state.ExecutionId, diskFill)

	if err := diskFill.Start(); err != nil {
		return nil, extension_kit.ToError("Failed to fill disk on host", err)
	}

	messages := []action_kit_api.Message{
		{
			Level:   extutil.Ptr(action_kit_api.Info),
			Message: fmt.Sprintf("Starting fill disk on host with args %s", diskFill.Args()),
		},
	}

	if diskFill.Noop() {
		messages = append(messages, action_kit_api.Message{
			Level:   extutil.Ptr(action_kit_api.Info),
			Message: "Noop mode is enabled. No disk will be filled, because the disk is already filled enough.",
		})
	} else {
		messages = append(messages, action_kit_api.Message{
			Level:   extutil.Ptr(action_kit_api.Info),
			Message: diskfill.UnlinkedFileMessage,
		})
	}

	return &action_kit_api.StartResult{
		Messages: new(messages),
	}, nil
}

func (a *fillDiskAction) Status(_ context.Context, state *FillDiskActionState) (*action_kit_api.StatusResult, error) {
	s, ok := a.diskfills.Load(state.ExecutionId)
	if !ok {
		return unknownExecutionStatus(), nil
	}
	if _, err := s.(diskfill.Diskfill).Exited(); err == nil {
		return &action_kit_api.StatusResult{Completed: false}, nil
	} else {
		return &action_kit_api.StatusResult{
			Completed: true,
			Error: &action_kit_api.ActionKitError{
				Status: extutil.Ptr(action_kit_api.Failed),
				Title:  fmt.Sprintf("Failed to fill disk on host: %s", err.Error()),
			},
		}, nil
	}
}

func (a *fillDiskAction) Stop(_ context.Context, state *FillDiskActionState) (*action_kit_api.StopResult, error) {
	if err := a.stopFillDiskHost(state.ExecutionId); err != nil {
		return nil, extension_kit.ToError("Failed to stop fill disk on host", err)
	}

	return &action_kit_api.StopResult{
		Messages: &[]action_kit_api.Message{
			{
				Level:   extutil.Ptr(action_kit_api.Info),
				Message: "Canceled fill disk on host",
			},
		},
	}, nil
}

func (a *fillDiskAction) stopFillDiskHost(executionId uuid.UUID) error {
	s, ok := a.diskfills.LoadAndDelete(executionId)
	if !ok {
		return errors.New("no diskfill host found")
	}

	return s.(diskfill.Diskfill).Stop()
}
