package user

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/inventory"
	"github.com/cloudreve/Cloudreve/v4/pkg/cache"
	"github.com/cloudreve/Cloudreve/v4/pkg/hashid"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
)

// oneTimeTestCache makes the old Get/Delete race deterministic: both Get calls
// read the value and wait until both have arrived before either can Delete it.
type oneTimeTestCache struct {
	cache.Driver
	memo       *cache.MemoStore
	rendezvous *sync.WaitGroup
}

func newOneTimeTestCache(concurrent bool) *oneTimeTestCache {
	c := &oneTimeTestCache{memo: &cache.MemoStore{Store: &sync.Map{}}}
	if concurrent {
		c.rendezvous = &sync.WaitGroup{}
		c.rendezvous.Add(2)
	}
	return c
}

func (c *oneTimeTestCache) Set(key string, value any, ttl int) error {
	return c.memo.Set(key, value, ttl)
}

func (c *oneTimeTestCache) Get(key string) (any, bool) {
	value, ok := c.memo.Get(key)
	if ok && c.rendezvous != nil {
		c.rendezvous.Done()
		c.rendezvous.Wait()
	}
	return value, ok
}

func (c *oneTimeTestCache) Take(key string) (any, bool) {
	return c.memo.Take(key)
}

func (c *oneTimeTestCache) Delete(prefix string, keys ...string) error {
	return c.memo.Delete(prefix, keys...)
}

type oneTimeTestDep struct {
	dependency.Dep
	kv    cache.Driver
	users inventory.UserClient
}

func (d *oneTimeTestDep) KV() cache.Driver { return d.kv }

func (d *oneTimeTestDep) UserClient() inventory.UserClient { return d.users }

func (d *oneTimeTestDep) WebAuthn(context.Context) (*webauthn.WebAuthn, error) {
	return &webauthn.WebAuthn{}, nil
}

type stopAfterResetConsumptionClient struct {
	inventory.UserClient
	calls atomic.Int32
}

func (c *stopAfterResetConsumptionClient) GetActiveByID(context.Context, int) (*ent.User, error) {
	c.calls.Add(1)
	return nil, errors.New("stop after reset token consumption")
}

var oneTimeTestGinMode sync.Once

func newOneTimeTestContext(dep dependency.Dep, uid int, authenticated bool) *gin.Context {
	oneTimeTestGinMode.Do(func() { gin.SetMode(gin.TestMode) })
	c, engine := gin.CreateTestContext(httptest.NewRecorder())
	engine.ContextWithFallback = true
	ctx := context.WithValue(context.Background(), dependency.DepCtx{}, dep)
	ctx = context.WithValue(ctx, hashid.ObjectIDCtx{}, uid)
	if authenticated {
		ctx = context.WithValue(ctx, inventory.UserCtx{}, &ent.User{ID: uid})
	}
	c.Request = httptest.NewRequest("POST", "/", nil).WithContext(ctx)
	return c
}

func runOneTimeCalls(t *testing.T, calls ...func() error) []error {
	t.Helper()
	results := make(chan error, len(calls))
	for _, call := range calls {
		go func() {
			results <- call()
		}()
	}

	errs := make([]error, 0, len(calls))
	for range calls {
		select {
		case err := <-results:
			errs = append(errs, err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for concurrent one-time session consumers")
		}
	}
	return errs
}

func requireOneTimeErrorCode(t *testing.T, err error, code int) {
	t.Helper()
	var appErr serializer.AppError
	if !errors.As(err, &appErr) {
		t.Fatalf("error = %v, want serializer.AppError code %d", err, code)
	}
	if appErr.Code != code {
		t.Fatalf("error code = %d (%v), want %d", appErr.Code, err, code)
	}
}

func countOneTimeErrorCode(t *testing.T, errs []error, code int) int {
	t.Helper()
	count := 0
	for _, err := range errs {
		var appErr serializer.AppError
		if !errors.As(err, &appErr) {
			t.Fatalf("error = %v, want serializer.AppError", err)
		}
		if appErr.Code == code {
			count++
		}
	}
	return count
}

func TestUserResetConsumesTokenAtomically(t *testing.T) {
	kv := newOneTimeTestCache(true)
	if err := kv.Set("user_reset_7", "reset-secret", 300); err != nil {
		t.Fatal(err)
	}
	users := &stopAfterResetConsumptionClient{}
	dep := &oneTimeTestDep{kv: kv, users: users}
	service := &UserResetService{Password: "new-password", Secret: "reset-secret"}

	errs := runOneTimeCalls(t,
		func() error {
			_, err := service.Reset(newOneTimeTestContext(dep, 7, false))
			return err
		},
		func() error {
			_, err := service.Reset(newOneTimeTestContext(dep, 7, false))
			return err
		},
	)

	if got := countOneTimeErrorCode(t, errs, serializer.CodeUserNotFound); got != 1 {
		t.Fatalf("%d requests consumed the reset token, want exactly 1; errors: %v", got, errs)
	}
	if got := countOneTimeErrorCode(t, errs, serializer.CodeTempLinkExpired); got != 1 {
		t.Fatalf("%d requests saw an expired reset token, want exactly 1; errors: %v", got, errs)
	}
	if got := users.calls.Load(); got != 1 {
		t.Fatalf("GetActiveByID called %d times, want 1", got)
	}
}

func TestUserResetRejectsMalformedTokenType(t *testing.T) {
	kv := newOneTimeTestCache(false)
	if err := kv.Set("user_reset_7", 123, 300); err != nil {
		t.Fatal(err)
	}
	users := &stopAfterResetConsumptionClient{}
	dep := &oneTimeTestDep{kv: kv, users: users}
	service := &UserResetService{Password: "new-password", Secret: "reset-secret"}

	_, err := service.Reset(newOneTimeTestContext(dep, 7, false))
	requireOneTimeErrorCode(t, err, serializer.CodeTempLinkExpired)
	if got := users.calls.Load(); got != 0 {
		t.Fatalf("GetActiveByID called %d times for malformed token, want 0", got)
	}
	if _, ok := kv.memo.Get("user_reset_7"); !ok {
		t.Fatal("rejected malformed reset token should not consume the cached entry")
	}
}

func TestUserResetRejectsWrongSecretWithoutConsumingToken(t *testing.T) {
	kv := newOneTimeTestCache(false)
	if err := kv.Set("user_reset_7", "reset-secret", 300); err != nil {
		t.Fatal(err)
	}
	users := &stopAfterResetConsumptionClient{}
	dep := &oneTimeTestDep{kv: kv, users: users}
	service := &UserResetService{Password: "new-password", Secret: "wrong-secret"}

	_, err := service.Reset(newOneTimeTestContext(dep, 7, false))
	requireOneTimeErrorCode(t, err, serializer.CodeTempLinkExpired)
	if got := users.calls.Load(); got != 0 {
		t.Fatalf("GetActiveByID called %d times for wrong secret, want 0", got)
	}
	if value, ok := kv.memo.Get("user_reset_7"); !ok || value != "reset-secret" {
		t.Fatal("wrong secret consumed or changed the valid reset token")
	}
}

func TestFinishPasskeyLoginConsumesChallengeAtomically(t *testing.T) {
	kv := newOneTimeTestCache(true)
	if err := kv.Set(authnSessionKey+"login-session", webauthn.SessionData{Challenge: "challenge"}, 300); err != nil {
		t.Fatal(err)
	}
	dep := &oneTimeTestDep{kv: kv}
	service := &FinishPasskeyLoginService{Response: "{", SessionID: "login-session"}

	errs := runOneTimeCalls(t,
		func() error {
			_, err := service.FinishPasskeyLogin(newOneTimeTestContext(dep, 0, false))
			return err
		},
		func() error {
			_, err := service.FinishPasskeyLogin(newOneTimeTestContext(dep, 0, false))
			return err
		},
	)

	if got := countOneTimeErrorCode(t, errs, serializer.CodeParamErr); got != 1 {
		t.Fatalf("%d requests consumed the login challenge, want exactly 1; errors: %v", got, errs)
	}
	if got := countOneTimeErrorCode(t, errs, serializer.CodeNotFound); got != 1 {
		t.Fatalf("%d requests missed the login challenge, want exactly 1; errors: %v", got, errs)
	}
}

func TestFinishPasskeyRegisterConsumesChallengeAtomically(t *testing.T) {
	kv := newOneTimeTestCache(true)
	if err := kv.Set(authnSessionKey+"7", webauthn.SessionData{Challenge: "challenge"}, 300); err != nil {
		t.Fatal(err)
	}
	dep := &oneTimeTestDep{kv: kv}
	service := &FinishPasskeyRegisterService{Response: "{", Name: "key", UA: "agent"}

	errs := runOneTimeCalls(t,
		func() error {
			_, err := service.FinishPasskeyRegister(newOneTimeTestContext(dep, 7, true))
			return err
		},
		func() error {
			_, err := service.FinishPasskeyRegister(newOneTimeTestContext(dep, 7, true))
			return err
		},
	)

	if got := countOneTimeErrorCode(t, errs, serializer.CodeParamErr); got != 1 {
		t.Fatalf("%d requests consumed the registration challenge, want exactly 1; errors: %v", got, errs)
	}
	if got := countOneTimeErrorCode(t, errs, serializer.CodeNotFound); got != 1 {
		t.Fatalf("%d requests missed the registration challenge, want exactly 1; errors: %v", got, errs)
	}
}

func TestFinishPasskeyRejectsMalformedChallengeType(t *testing.T) {
	t.Run("login", func(t *testing.T) {
		kv := newOneTimeTestCache(false)
		if err := kv.Set(authnSessionKey+"login-session", "not a session", 300); err != nil {
			t.Fatal(err)
		}
		dep := &oneTimeTestDep{kv: kv}
		service := &FinishPasskeyLoginService{Response: "{", SessionID: "login-session"}

		_, err := service.FinishPasskeyLogin(newOneTimeTestContext(dep, 0, false))
		requireOneTimeErrorCode(t, err, serializer.CodeInternalSetting)
		if _, ok := kv.memo.Get(authnSessionKey + "login-session"); ok {
			t.Fatal("malformed login challenge was not consumed")
		}
	})

	t.Run("register", func(t *testing.T) {
		kv := newOneTimeTestCache(false)
		if err := kv.Set(authnSessionKey+"7", "not a session", 300); err != nil {
			t.Fatal(err)
		}
		dep := &oneTimeTestDep{kv: kv}
		service := &FinishPasskeyRegisterService{Response: "{", Name: "key", UA: "agent"}

		_, err := service.FinishPasskeyRegister(newOneTimeTestContext(dep, 7, true))
		requireOneTimeErrorCode(t, err, serializer.CodeInternalSetting)
		if _, ok := kv.memo.Get(authnSessionKey + "7"); ok {
			t.Fatal("malformed registration challenge was not consumed")
		}
	})
}
