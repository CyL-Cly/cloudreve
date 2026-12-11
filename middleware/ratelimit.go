package middleware

import (
	"time"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	"github.com/gin-gonic/gin"
)

// rateLimitPrefix is the KV prefix used for fixed-window rate limit counters.
const rateLimitPrefix = "rate_limit_"

// LimitReplay throttles an endpoint to at most limit requests per window, per
// client IP and per route. It is a fixed-window counter kept in the shared KV
// store, which is enough to blunt online guessing against short numeric
// credentials (TOTP codes, share passwords) and does not need to be exact.
//
// The counter uses the KV driver's increment-free Set/Get pair; a lost update
// under heavy concurrency can only make the limiter slightly more permissive,
// never lock a legitimate user out.
func LimitReplay(limit int, window time.Duration) gin.HandlerFunc {
	if limit <= 0 {
		limit = 1
	}
	if window <= 0 {
		window = time.Minute
	}
	windowSeconds := int(window.Seconds())
	if windowSeconds < 1 {
		windowSeconds = 1
	}

	return func(c *gin.Context) {
		dep := dependency.FromContext(c)
		kv := dep.KV()
		if kv == nil {
			c.Next()
			return
		}

		key := rateLimitPrefix + c.FullPath() + "_" + c.ClientIP()
		count := 0
		if raw, ok := kv.Get(key); ok {
			if v, ok := raw.(int); ok {
				count = v
			}
		}

		if count >= limit {
			c.JSON(200, serializer.ErrWithDetails(c, serializer.CodeRateLimitExceeded,
				"Too many requests, please try again later", nil))
			c.Abort()
			return
		}

		// Refresh the TTL on every hit so the window marches with activity.
		_ = kv.Set(key, count+1, windowSeconds)

		c.Next()
	}
}
