package manager

import (
	"testing"
	"time"
)

func TestEntityUrlCacheTTLUsesActualExpiry(t *testing.T) {
	margin := 600
	if entityUrlCacheTTL(nil, margin) >= 0 {
		t.Fatal("nil expiry must not be cached")
	}

	expire := time.Now().Add(15 * time.Minute)
	ttl := entityUrlCacheTTL(&expire, margin)
	if ttl < 14*60-margin-2 || ttl > 15*60-margin+2 {
		t.Fatalf("ttl = %d, want about %d", ttl, 15*60-margin)
	}

	// Requested 1h expiry must not be used; this helper only sees actual expiry.
	requested := time.Now().Add(time.Hour)
	if entityUrlCacheTTL(&requested, margin) <= 15*60 {
		t.Fatal("helper should reflect the expiry it is given")
	}
}

func TestEntityUrlCacheStillValidRespectsMargin(t *testing.T) {
	now := time.Date(2026, 11, 24, 9, 30, 0, 0, time.FixedZone("CST", 8*3600))
	margin := 600

	if !entityUrlCacheStillValid(nil, margin, now) {
		t.Fatal("nil expiry should stay valid")
	}

	stale := now.Add(15 * time.Minute).Add(-16 * time.Minute) // already expired relative to now?
	expired := now.Add(-time.Minute)
	if entityUrlCacheStillValid(&expired, margin, now) {
		t.Fatal("expired URL must be rejected")
	}
	_ = stale

	insideMargin := now.Add(5 * time.Minute)
	if entityUrlCacheStillValid(&insideMargin, margin, now) {
		t.Fatal("URL inside the safety margin must be regenerated")
	}

	fresh := now.Add(15 * time.Minute)
	if !entityUrlCacheStillValid(&fresh, margin, now) {
		t.Fatal("fresh 15-minute URL should still be served")
	}
}
