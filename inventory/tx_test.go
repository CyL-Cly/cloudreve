package inventory

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/ent/enttest"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/cloudreve/Cloudreve/v4/pkg/boolset"
	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
	"github.com/stretchr/testify/require"
)

func newStorageDiffTestUsers(t *testing.T) (*ent.Client, string, *ent.User, *ent.User) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "storage-diff.db")
	client := enttest.Open(t, "sqlite3", dbPath)
	t.Cleanup(func() { _ = client.Close() })

	permissions := boolset.BooleanSet{}
	group, err := client.Group.Create().SetName("test-group").SetPermissions(&permissions).Save(ctx)
	require.NoError(t, err)
	first, err := client.User.Create().SetEmail("first@example.invalid").SetNick("first").SetGroupUsers(group.ID).
		SetSettings(&types.UserSetting{PreferredTheme: "first"}).Save(ctx)
	require.NoError(t, err)
	second, err := client.User.Create().SetEmail("second@example.invalid").SetNick("second").SetGroupUsers(group.ID).
		SetSettings(&types.UserSetting{PreferredTheme: "second"}).Save(ctx)
	require.NoError(t, err)
	return client, dbPath, first, second
}

func TestCommitWithStorageDiffCommitsAtomically(t *testing.T) {
	client, _, first, second := newStorageDiffTestUsers(t)
	ctx := context.Background()
	uc := NewUserClient(client)
	txUc, tx, txCtx, err := WithTx(ctx, uc)
	require.NoError(t, err)

	_, err = txUc.GetClient().User.UpdateOneID(first.ID).SetNick("committed").Save(txCtx)
	require.NoError(t, err)
	tx.AppendStorageDiff(StorageDiff{first.ID: 11, second.ID: 22})
	require.NoError(t, CommitWithStorageDiff(txCtx, tx, logging.NewConsoleLogger(logging.LevelError), uc))

	firstAfter, err := client.User.Get(ctx, first.ID)
	require.NoError(t, err)
	secondAfter, err := client.User.Get(ctx, second.ID)
	require.NoError(t, err)
	require.Equal(t, "committed", firstAfter.Nick)
	require.Equal(t, int64(11), firstAfter.Storage)
	require.Equal(t, int64(22), secondAfter.Storage)
}

func TestCommitWithStorageDiffRollsBackAllUsersOnFailure(t *testing.T) {
	client, dbPath, first, second := newStorageDiffTestUsers(t)
	ctx := context.Background()

	rawDB, err := sql.Open("sqlite3", dbPath)
	require.NoError(t, err)
	_, err = rawDB.Exec(fmt.Sprintf(`CREATE TRIGGER fail_second_storage_update
		BEFORE UPDATE OF storage ON users
		WHEN OLD.id = %d
		BEGIN
			SELECT RAISE(FAIL, 'injected storage diff failure');
		END;`, second.ID))
	require.NoError(t, err)
	require.NoError(t, rawDB.Close())

	uc := NewUserClient(client)
	txUc, tx, txCtx, err := WithTx(ctx, uc)
	require.NoError(t, err)
	_, err = txUc.GetClient().User.UpdateOneID(first.ID).SetNick("must-roll-back").Save(txCtx)
	require.NoError(t, err)
	tx.AppendStorageDiff(StorageDiff{first.ID: 11, second.ID: 22})

	err = CommitWithStorageDiff(txCtx, tx, logging.NewConsoleLogger(logging.LevelError), uc)
	require.ErrorContains(t, err, "injected storage diff failure")

	firstAfter, getErr := client.User.Get(ctx, first.ID)
	require.NoError(t, getErr)
	secondAfter, getErr := client.User.Get(ctx, second.ID)
	require.NoError(t, getErr)
	require.Equal(t, "first", firstAfter.Nick, "the file transaction must roll back with the storage update")
	require.Zero(t, firstAfter.Storage, "an earlier user's update must not survive a later user's failure")
	require.Zero(t, secondAfter.Storage)
}
