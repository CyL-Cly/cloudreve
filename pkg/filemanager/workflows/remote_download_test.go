package workflows

import (
	"context"
	"errors"
	"testing"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/ent/task"
	"github.com/cloudreve/Cloudreve/v4/inventory"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/cloudreve/Cloudreve/v4/pkg/cluster"
	"github.com/cloudreve/Cloudreve/v4/pkg/downloader"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
	"github.com/cloudreve/Cloudreve/v4/pkg/queue"
	"github.com/cloudreve/Cloudreve/v4/pkg/setting"
)

type workflowSettingStore struct{}

func (workflowSettingStore) Get(_ context.Context, _ string, defaultVal any) any {
	return defaultVal
}

type recordingCreateTaskNode struct {
	cluster.Node
	createTaskCalls int
}

func (n *recordingCreateTaskNode) CreateTask(_ context.Context, _ string, _ string) (int, error) {
	n.createTaskCalls++
	return 1, nil
}

func TestSlaveTransferRejectsUnsafeDownloadName(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []downloader.TaskFile
	}{
		{
			name: "only unsafe entry",
			files: []downloader.TaskFile{
				{Index: 1, Name: "../outside.txt", Size: 8, Selected: true},
			},
		},
		{
			name: "unsafe entry after safe entry",
			files: []downloader.TaskFile{
				{Index: 1, Name: "safe.txt", Size: 8, Selected: true},
				{Index: 2, Name: "nested/../../outside.txt", Size: 8, Selected: true},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := &recordingCreateTaskNode{}
			m := &RemoteDownloadTask{
				DBTask: &queue.DBTask{Task: &ent.Task{PublicState: &types.TaskPublicState{}}},
				l:      logging.NewConsoleLogger(logging.LevelError),
				node:   node,
				state: &RemoteDownloadTaskState{
					Dst: "cloudreve://my/dst",
					Status: &downloader.TaskStatus{
						SavePath: t.TempDir(),
						Files:    tc.files,
					},
				},
			}
			dep := dependency.NewDependency(dependency.WithSettingProvider(setting.NewProvider(workflowSettingStore{})))
			ctx := context.WithValue(context.Background(), inventory.UserCtx{}, &ent.User{ID: 7})

			status, err := m.slaveTransfer(ctx, dep)
			if status != task.StatusError {
				t.Fatalf("slaveTransfer() status = %q, want %q", status, task.StatusError)
			}
			if !errors.Is(err, queue.CriticalErr) {
				t.Fatalf("slaveTransfer() error = %v, want CriticalErr", err)
			}
			if node.createTaskCalls != 0 {
				t.Fatalf("CreateTask() called %d times for unsafe download entry", node.createTaskCalls)
			}
			if m.state.SlaveUploadTaskID != 0 {
				t.Fatalf("SlaveUploadTaskID = %d, want 0", m.state.SlaveUploadTaskID)
			}
		})
	}
}
