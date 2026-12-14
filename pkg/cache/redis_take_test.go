package cache

import (
	"testing"

	"github.com/gomodule/redigo/redis"
	"github.com/rafaeljusto/redigomock"
	"github.com/stretchr/testify/require"
)

func TestRedisStoreTakeUsesAtomicGetDel(t *testing.T) {
	conn := redigomock.NewConn()
	pool := &redis.Pool{
		Dial:    func() (redis.Conn, error) { return conn, nil },
		MaxIdle: 10,
	}
	store := &RedisStore{pool: pool}

	expectVal, err := serializer("test val")
	require.NoError(t, err)
	cmd := conn.Command("GETDEL", "test").Expect(expectVal)
	val, ok := store.Take("test")
	require.True(t, ok)
	require.Equal(t, "test val", val)
	require.Equal(t, 1, conn.Stats(cmd), "Take must use one atomic GETDEL command")

	conn.Clear()
	cmd = conn.Command("GETDEL", "test").Expect(nil)
	val, ok = store.Take("test")
	require.False(t, ok)
	require.Nil(t, val)
	require.Equal(t, 1, conn.Stats(cmd))
}
