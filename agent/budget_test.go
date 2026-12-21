package main

import (
	"encoding/base64"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func tbudget(floor int, dims ...string) *Budget {
	yes := true
	p := Policy{Service: "t", Budget: &BudgetConfig{
		Enabled: true, FloorDistinct: floor, WindowMinutes: 10,
		Dimensions: dims, EntitledUnmetered: &yes, WarmupMinutes: 120,
	}}
	return newBudget(p, time.Now)
}

func TestBudgetDisabledWhenUnset(t *testing.T) {
	if newBudget(Policy{Service: "t"}, time.Now) != nil {
		t.Fatal("budget should be nil when no policy block")
	}
	if newBudget(Policy{Service: "t", Budget: &BudgetConfig{Enabled: false}}, time.Now) != nil {
		t.Fatal("budget should be nil when disabled")
	}
}

// A distributed scrape — one new record each from many different subnets — must
// still trip the global segment, which per-IP limits never would.
func TestBudgetClampsDistributedScrape(t *testing.T) {
	b := tbudget(5, "subnet", "global")
	// 5 distinct records from 5 distinct /24s: under the global floor of 5.
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest("GET", fmt.Sprintf("/account?id=%d", i), nil)
		r.Header.Set("X-Real-IP", fmt.Sprintf("10.0.%d.7", i))
		if dim, ok := b.admit(r, r.Header.Get("X-Real-IP"), b.recordKey(r)); !ok {
			t.Fatalf("record %d unexpectedly clamped at %s", i, dim)
		}
	}
	// The 6th distinct record, from yet another subnet, pushes global over 5.
	r := httptest.NewRequest("GET", "/account?id=99", nil)
	r.Header.Set("X-Real-IP", "10.0.99.7")
	if dim, ok := b.admit(r, r.Header.Get("X-Real-IP"), b.recordKey(r)); ok || dim != "exfil_budget_global" {
		t.Fatalf("distributed scrape not clamped: dim=%q ok=%v", dim, ok)
	}
}

// Re-reading the same record any number of times is free: distinct count stays 1.
func TestBudgetReReadIsFree(t *testing.T) {
	b := tbudget(2, "subnet", "global")
	r := httptest.NewRequest("GET", "/account?id=1", nil)
	r.Header.Set("X-Real-IP", "10.0.0.7")
	for i := 0; i < 50; i++ {
		if _, ok := b.admit(r, r.Header.Get("X-Real-IP"), b.recordKey(r)); !ok {
			t.Fatalf("re-read %d clamped; distinct should stay 1", i)
		}
	}
}

func bearer(sub, role string) string {
	p := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + sub + `","role":"` + role + `"}`))
	return "Bearer eyJhbGciOiJub25lIn0." + p + ".sig"
}

// A caller reading its OWN record (principal id == record id) is free, any
// number of times — but reading OTHERS' records is still metered.
func TestBudgetOwnRecordFree(t *testing.T) {
	b := tbudget(2, "principal", "global")
	jwt := bearer("42", "customer")
	for i := 0; i < 50; i++ {
		r := httptest.NewRequest("GET", "/account?id=42", nil) // own record
		r.Header.Set("Authorization", jwt)
		if _, ok := b.admit(r, "10.0.0.7", b.recordKey(r)); !ok {
			t.Fatalf("own-record read %d clamped", i)
		}
	}
	other := func(id int) bool {
		r := httptest.NewRequest("GET", fmt.Sprintf("/account?id=%d", id), nil)
		r.Header.Set("Authorization", jwt)
		_, ok := b.admit(r, "10.0.0.7", b.recordKey(r))
		return ok
	}
	other(7)
	other(8)
	if other(9) { // floor 2: the 3rd distinct OTHER record trips
		t.Fatal("cross-record reads must be metered even for the record's owner")
	}
}

// An authenticated power user (sales) reading OTHERS' records is metered against
// its role baseline — it is NOT auto-exempt just for being authenticated.
func TestBudgetAuthedCrossRecordMetered(t *testing.T) {
	b := tbudget(3, "principal")
	jwt := bearer("1", "sales")
	hit := func(id int) bool {
		r := httptest.NewRequest("GET", fmt.Sprintf("/account?id=%d", id), nil)
		r.Header.Set("Authorization", jwt)
		_, ok := b.admit(r, "10.0.0.7", b.recordKey(r))
		return ok
	}
	for i := 2; i <= 4; i++ { // ids 2,3,4 (not the caller's own id 1): count -> 3
		if !hit(i) {
			t.Fatalf("sales record %d clamped early", i)
		}
	}
	if hit(5) { // floor 3: the 4th distinct other record trips
		t.Fatal("authenticated cross-record access should be metered, not free")
	}
}

// A named service/batch account is fully exempt.
func TestBudgetExemptPrincipal(t *testing.T) {
	yes := true
	p := Policy{Service: "t", Budget: &BudgetConfig{Enabled: true, Dimensions: []string{"principal"},
		WindowMinutes: 10, FloorDistinct: 2, WarmupMinutes: 120, EntitledUnmetered: &yes,
		ExemptPrincipals: []string{"batch-export"}}}
	b := newBudget(p, time.Now)
	for i := 0; i < 50; i++ {
		r := httptest.NewRequest("GET", fmt.Sprintf("/account?id=%d", i), nil)
		r.Header.Set("Authorization", "Bearer batch-export-token-xyz")
		if _, ok := b.admit(r, "10.0.0.7", b.recordKey(r)); !ok {
			t.Fatalf("exempt service account clamped at %d", i)
		}
	}
}

// After the window elapses, a segment's distinct count resets.
func TestBudgetWindowRolls(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	yes := true
	p := Policy{Service: "t", Budget: &BudgetConfig{Enabled: true, FloorDistinct: 3,
		WindowMinutes: 10, Dimensions: []string{"global"}, EntitledUnmetered: &yes, WarmupMinutes: 120}}
	b := newBudget(p, func() time.Time { return now })
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("GET", fmt.Sprintf("/a?id=%d", i), nil)
		r.Header.Set("X-Real-IP", "10.0.0.7")
		if _, ok := b.admit(r, "10.0.0.7", b.recordKey(r)); !ok {
			t.Fatalf("record %d clamped before window roll", i)
		}
	}
	r := httptest.NewRequest("GET", "/a?id=3", nil)
	if _, ok := b.admit(r, "10.0.0.7", b.recordKey(r)); ok {
		t.Fatal("4th record should breach floor of 3 within window")
	}
	now = now.Add(11 * time.Minute) // window elapses
	r = httptest.NewRequest("GET", "/a?id=4", nil)
	if _, ok := b.admit(r, "10.0.0.7", b.recordKey(r)); !ok {
		t.Fatal("record after window roll should be admitted on a fresh count")
	}
}

// #1: once the global dimension has learned its OWN window-over-window rate, it
// clamps at k x that rate — which is well below a high floor — so a distributed
// scrape that keeps every subnet at 1 record (slipping under any per-segment
// floor) still trips the global backstop.
func TestBudgetSelfBaselineBeatsJustUnderFloor(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	no := false // meter everyone (no entitled bypass) for the test
	off := -1.0 // disable jitter for a deterministic assertion
	p := Policy{Service: "t", Budget: &BudgetConfig{Enabled: true,
		Dimensions: []string{"global"}, WindowMinutes: 10, SensitivityK: 2,
		FloorDistinct: 50, WarmupMinutes: 1, ThresholdJitter: off, EntitledUnmetered: &no}}
	b := newBudget(p, func() time.Time { return now })

	// Window 1: legitimate baseline of 3 distinct records (well under floor 50).
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest("GET", fmt.Sprintf("/a?id=%d", i), nil)
		if _, ok := b.admit(r, "10.0.0.7", b.recordKey(r)); !ok {
			t.Fatalf("baseline record %d clamped", i)
		}
	}
	// Roll into window 2: global learns ewmaSelf = 3, so threshold = k*3 = 6.
	now = now.Add(11 * time.Minute)

	// Distributed scrape: a brand-new /24 for every record, each subnet at 1 —
	// no per-segment floor would ever fire. The global backstop must.
	breachAt := -1
	for i := 0; i < 30; i++ {
		r := httptest.NewRequest("GET", fmt.Sprintf("/a?id=%d", 100+i), nil)
		ip := fmt.Sprintf("10.%d.%d.7", i/250, i%250)
		if dim, ok := b.admit(r, ip, b.recordKey(r)); !ok {
			if dim != "exfil_budget_global" {
				t.Fatalf("wrong dim: %s", dim)
			}
			breachAt = i
			break
		}
	}
	// records 0..5 fill the count to 6; the 7th (i==6) exceeds k*ewmaSelf=6.
	if breachAt != 6 {
		t.Fatalf("global self-baseline clamp fired at i=%d, want 6 (floor was 50)", breachAt)
	}
}

// #2: the clamp line is jittered deterministically per (salt, dimension, window)
// so it cannot be hugged — same window reproducible, different windows differ,
// always within the configured band.
func TestBudgetThresholdJitter(t *testing.T) {
	p := Policy{Service: "t", Budget: &BudgetConfig{Enabled: true,
		Dimensions: []string{"global"}, WindowMinutes: 10, ThresholdJitter: 0.15}}
	b := newBudget(p, time.Now)
	t0 := time.Unix(1_700_000_000, 0)
	f1 := b.jitterFactor("global", t0)
	f2 := b.jitterFactor("global", t0.Add(3*time.Minute)) // same 10-min window
	f3 := b.jitterFactor("global", t0.Add(20*time.Minute)) // two windows later
	if f1 != f2 {
		t.Fatalf("jitter not stable within a window: %v vs %v", f1, f2)
	}
	if f1 == f3 {
		t.Fatal("jitter did not move between windows")
	}
	for _, f := range []float64{f1, f3} {
		if f < 0.85 || f > 1.15 {
			t.Fatalf("jitter %v outside +/-15%% band", f)
		}
	}
}

func TestRouteTemplateAndSubnet(t *testing.T) {
	if got := routeTemplate("/account/504/orders/9"); got != "/account/:id/orders/:id" {
		t.Fatalf("route template: %q", got)
	}
	if got := subnetOf("10.1.2.3", 24, 48); got != "10.1.2.0/24" {
		t.Fatalf("subnet: %q", got)
	}
}
