package cache

import (
	"encoding/gob"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cloudreve/Cloudreve/v4/pkg/logging"
	"github.com/cloudreve/Cloudreve/v4/pkg/util"
)

// MemoStore 内存存储驱动
type MemoStore struct {
	Store *sync.Map
}

// item 存储的对象
type itemWithTTL struct {
	Expires int64
	Value   interface{}
}

const DefaultCacheFile = "cache_persist.bin"

func newItem(value interface{}, expires int) itemWithTTL {
	expires64 := int64(expires)
	if expires > 0 {
		expires64 = time.Now().Unix() + expires64
	}
	return itemWithTTL{
		Value:   value,
		Expires: expires64,
	}
}

// getValue 从itemWithTTL中取值
func getValue(item any, ok bool) (any, bool) {
	if !ok {
		return nil, ok
	}

	var itemObj itemWithTTL
	if itemObj, ok = item.(itemWithTTL); !ok {
		return item, true
	}

	if itemObj.Expires > 0 && itemObj.Expires < time.Now().Unix() {
		return nil, false
	}

	return itemObj.Value, ok

}

// GarbageCollect 回收已过期的缓存
func (store *MemoStore) GarbageCollect(l logging.Logger) {
	store.Store.Range(func(key, value any) bool {
		if item, ok := value.(itemWithTTL); ok {
			if item.Expires > 0 && item.Expires < time.Now().Unix() {
				l.Debug("Cache %q is garbage collected.", key.(string))
				store.Store.Delete(key)
			}
		}
		return true
	})
}

// NewMemoStore 新建内存存储
func NewMemoStore(persistFile string, l logging.Logger) *MemoStore {
	store := &MemoStore{
		Store: &sync.Map{},
	}

	if persistFile != "" {
		if err := store.Restore(persistFile); err != nil {
			l.Warning("Failed to restore cache from disk: %s", err)
		}
	}

	return store
}

// Set 存储值
func (store *MemoStore) Set(key string, value any, ttl int) error {
	store.Store.Store(key, newItem(value, ttl))
	return nil
}

// Get 取值
func (store *MemoStore) Get(key string) (any, bool) {
	return getValue(store.Store.Load(key))
}

// Take atomically fetches and removes a value. sync.Map.LoadAndDelete
// guarantees that two concurrent callers can never observe the same entry.
func (store *MemoStore) Take(key string) (any, bool) {
	raw, ok := store.Store.LoadAndDelete(key)
	return getValue(raw, ok)
}

// Gets 批量取值
func (store *MemoStore) Gets(keys []string, prefix string) (map[string]any, []string) {
	var res = make(map[string]interface{})
	var notFound = make([]string, 0, len(keys))

	for _, key := range keys {
		if value, ok := getValue(store.Store.Load(prefix + key)); ok {
			res[key] = value
		} else {
			notFound = append(notFound, key)
		}
	}

	return res, notFound
}

// Sets 批量设置值
func (store *MemoStore) Sets(values map[string]any, prefix string) error {
	for key, value := range values {
		store.Store.Store(prefix+key, newItem(value, 0))
	}
	return nil
}

// Delete 批量删除值
func (store *MemoStore) Delete(prefix string, keys ...string) error {
	for _, key := range keys {
		store.Store.Delete(prefix + key)
	}

	// No key is presented, delete all entries with given prefix.
	if len(keys) == 0 {
		store.Store.Range(func(key, value any) bool {
			if k, ok := key.(string); ok && strings.HasPrefix(k, prefix) {
				store.Store.Delete(key)
			}
			return true
		})
	}
	return nil
}

// Persist write memory store into cache
func (store *MemoStore) Persist(path string) error {
	persisted := make(map[string]itemWithTTL)
	store.Store.Range(func(key, value any) bool {
		v, ok := store.Store.Load(key)
		if _, ok := getValue(v, ok); ok {
			persisted[key.(string)] = v.(itemWithTTL)
		}

		return true
	})

	res, err := serializer(persisted)
	if err != nil {
		return fmt.Errorf("failed to serialize cache: %s", err)
	}

	// SECURITY: the memory cache holds session identifiers, secret_key and
	// encrypt_master_key. Only the owner may read it back.
	return writeFilePrivate(path, res)
}

// persistFileMode is the permission used for the on-disk cache snapshot. It
// must never be readable by other local users.
const persistFileMode os.FileMode = 0o600

// writeFilePrivate writes data to path with owner-only permissions, replacing
// any pre-existing file atomically. The previous file, if it exists, is chmoded
// before the write so a legacy 0644 snapshot cannot be swapped in.
func writeFilePrivate(path string, data []byte) error {
	// Correct a stale permission set left behind by an older release before
	// creating the replacement file.
	if util.Exists(path) {
		if err := os.Chmod(path, persistFileMode); err != nil {
			return fmt.Errorf("failed to tighten cache file permission: %w", err)
		}
	}

	if err := os.WriteFile(path, data, persistFileMode); err != nil {
		return err
	}

	// WriteFile honors the umask on create; enforce the mode explicitly.
	return os.Chmod(path, persistFileMode)
}

// Restore memory cache from disk file
func (store *MemoStore) Restore(path string) error {
	if !util.Exists(path) {
		return nil
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("failed to read cache file: %s", err)
	}

	defer func() {
		f.Close()
		os.Remove(path)
	}()

	persisted := &item{}
	dec := gob.NewDecoder(f)
	if err := dec.Decode(&persisted); err != nil {
		return fmt.Errorf("unknown cache file format: %s", err)
	}

	items := persisted.Value.(map[string]itemWithTTL)
	loaded := 0
	for k, v := range items {
		if _, ok := getValue(v, true); ok {
			loaded++
			store.Store.Store(k, v)
		} else {
			util.Log().Debug("Persisted cache %q is expired.", k)
		}
	}

	util.Log().Info("Restored %d items from %q into memory cache.", loaded, path)
	return nil
}

func (store *MemoStore) DeleteAll() error {
	store.Store.Range(func(key any, value any) bool {
		store.Store.Delete(key)
		return true
	})

	return nil
}
