package workflows

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent/task"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/cloudreve/Cloudreve/v4/pkg/auth"
	"github.com/cloudreve/Cloudreve/v4/pkg/cache"
	"github.com/cloudreve/Cloudreve/v4/pkg/cluster"
	"github.com/cloudreve/Cloudreve/v4/pkg/conf"
	"github.com/cloudreve/Cloudreve/v4/pkg/filemanager/fs"
	"github.com/cloudreve/Cloudreve/v4/pkg/hashid"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
	"github.com/cloudreve/Cloudreve/v4/pkg/queue"
	"github.com/cloudreve/Cloudreve/v4/pkg/setting"
)

func TestSlaveUploadProgressFuncTracksBytesOnce(t *testing.T) {
	fileProgress := &queue.Progress{Total: 10}
	uploadProgress := &queue.Progress{Total: 10}
	progressFunc := slaveUploadProgressFunc(fileProgress, uploadProgress)

	progressFunc(3, 3, 10)
	progressFunc(7, 4, 10)
	if fileProgress.Current != 7 || uploadProgress.Current != 7 {
		t.Fatalf("progress after callbacks = file %d, aggregate %d; want 7, 7", fileProgress.Current, uploadProgress.Current)
	}
	if fileProgress.Total != 10 {
		t.Fatalf("file total = %d, want 10", fileProgress.Total)
	}

	completeSlaveUploadProgress(fileProgress, uploadProgress, 10)
	completeSlaveUploadProgress(fileProgress, uploadProgress, 10)
	if fileProgress.Current != 10 || uploadProgress.Current != 10 {
		t.Fatalf("terminal progress = file %d, aggregate %d; want 10, 10", fileProgress.Current, uploadProgress.Current)
	}
}

type slaveUploadTestConfig struct {
	conf.ConfigProvider
}

func (slaveUploadTestConfig) System() *conf.System { return &conf.System{} }

type slaveUploadTestNode struct {
	cluster.Node
}

func (slaveUploadTestNode) IsMaster() bool { return true }

type slaveUploadTestNodePool struct {
	cluster.NodePool
}

func (slaveUploadTestNodePool) Get(_ context.Context, _ types.NodeCapability, _ int) (cluster.Node, error) {
	return slaveUploadTestNode{}, nil
}

type slaveUploadTestDep struct {
	dependency.Dep
	logger   logging.Logger
	settings setting.Provider
}

func (d *slaveUploadTestDep) ConfigProvider() conf.ConfigProvider { return slaveUploadTestConfig{} }
func (d *slaveUploadTestDep) Logger() logging.Logger              { return d.logger }
func (d *slaveUploadTestDep) NodePool(context.Context) (cluster.NodePool, error) {
	return slaveUploadTestNodePool{}, nil
}
func (d *slaveUploadTestDep) SettingProvider() setting.Provider { return d.settings }
func (d *slaveUploadTestDep) KV() cache.Driver                  { return nil }
func (d *slaveUploadTestDep) GeneralAuth() auth.Auth            { return nil }
func (d *slaveUploadTestDep) HashIDEncoder() hashid.Encoder     { return nil }

func TestSlaveUploadFailureCompletesAggregateProgress(t *testing.T) {
	root := t.TempDir()
	uri, err := fs.NewUriFromString("cloudreve://my/dst/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	state, err := json.Marshal(&SlaveUploadTaskState{
		MaxParallel: 1,
		UserID:      7,
		TempRoot:    root,
		Files: []SlaveUploadEntity{
			{Src: filepath.Join(root, "..", "outside.txt"), Uri: uri, Size: 12},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	logger := logging.NewConsoleLogger(logging.LevelError)
	dep := &slaveUploadTestDep{
		logger:   logger,
		settings: setting.NewProvider(workflowSettingStore{}),
	}
	ctx := context.WithValue(context.Background(), dependency.DepCtx{}, dep)
	uploadTask := NewSlaveUploadTask(ctx, &types.SlaveTaskProps{}, 1, string(state)).(*SlaveUploadTask)

	status, err := uploadTask.Do(ctx)
	if status != task.StatusError || err == nil {
		t.Fatalf("Do() = status %q, error %v; want error status and non-nil error", status, err)
	}
	progress := uploadTask.Progress(ctx)
	if got := progress[ProgressTypeUploadCount].Current; got != 1 {
		t.Fatalf("upload count current = %d, want 1", got)
	}
	if got := progress[ProgressTypeUpload].Current; got != 12 {
		t.Fatalf("aggregate upload current = %d, want 12", got)
	}
	if got := progress[ProgressTypeUploadSinglePrefix+"0"].Current; got != 12 {
		t.Fatalf("single-file current = %d, want 12", got)
	}
}
