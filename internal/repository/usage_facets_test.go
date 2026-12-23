package repository

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oh-my-cpa/oh-my-cpa/internal/security"
	"github.com/oh-my-cpa/oh-my-cpa/internal/usage"
)

// The independent grouped queries are the equivalence oracle for the combined read.
func readFacetsIndividually(r *Repository, ctx context.Context, instanceID string, fromMS, toMS int64) (UsageFacets, error) {
	facets := UsageFacets{
		Models:               []UsageFacetValue{},
		Providers:            []UsageFacetValue{},
		APIGroupKey:          []UsageFacetValue{},
		AuthIndexes:          []UsageFacetValue{},
		AccountIDs:           []UsageFacetValue{},
		Sources:              []UsageFacetValue{},
		Executors:            []UsageFacetValue{},
		ModelAliases:         []UsageFacetValue{},
		AuthTypes:            []UsageFacetValue{},
		ReasoningEfforts:     []UsageFacetValue{},
		ServiceTiers:         []UsageFacetValue{},
		ResolvedServiceTiers: []UsageFacetValue{},
	}
	if r == nil || r.SQL() == nil {
		return facets, errors.New("repository is not initialized")
	}
	columns := []struct {
		column     string
		maskColumn string
		target     *[]UsageFacetValue
	}{
		{column: "model", target: &facets.Models},
		{column: "provider", target: &facets.Providers},
		// The api_group_keys facet is the caller-key list, so it carries the
		// display mask. The mask is deterministic per key, so any non-empty mask
		// in the group labels the whole group.
		{column: "api_group_key", maskColumn: "api_key_mask", target: &facets.APIGroupKey},
		{column: "auth_index", target: &facets.AuthIndexes},
		{column: "account_id", target: &facets.AccountIDs},
		{column: "source", target: &facets.Sources},
		{column: "executor_type", target: &facets.Executors},
		{column: "model_alias", target: &facets.ModelAliases},
		{column: "auth_type", target: &facets.AuthTypes},
		{column: "reasoning_effort", target: &facets.ReasoningEfforts},
		{column: "service_tier", target: &facets.ServiceTiers},
		{column: RESOLVED_SERVICE_TIER_SQL, target: &facets.ResolvedServiceTiers},
	}
	for _, entry := range columns {
		if strings.TrimSpace(entry.column) == "" {
			continue
		}
		maskExpression := "''"
		if entry.maskColumn != "" {
			maskExpression = `COALESCE(MAX(NULLIF(` + entry.maskColumn + `, '')), '')`
		}
		rows, err := r.SQL().QueryContext(ctx, `
			SELECT `+entry.column+`, COUNT(1), `+maskExpression+`
			FROM usage_events e
			WHERE instance_id = ? AND timestamp_ms BETWEEN ? AND ? AND `+entry.column+` <> ''
			GROUP BY `+entry.column+`
			ORDER BY COUNT(1) DESC, `+entry.column+` ASC
			LIMIT 200`, instanceID, fromMS, toMS)
		if err != nil {
			return facets, fmt.Errorf("read usage facets %s: %w", entry.column, err)
		}
		values := []UsageFacetValue{}
		for rows.Next() {
			var value UsageFacetValue
			if errScan := rows.Scan(&value.Value, &value.Requests, &value.Mask); errScan != nil {
				rows.Close()
				return facets, fmt.Errorf("scan usage facet %s: %w", entry.column, errScan)
			}
			// Facet masks are stored values too, so legacy rows are converted here
			// as well; the list and detail views do the same in the API projection.
			value.Mask = security.NormalizeMask(value.Mask)
			values = append(values, value)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return facets, err
		}
		rows.Close()
		*entry.target = values
	}
	return facets, nil
}

func seedFacetDimensions(tb testing.TB, repo *Repository, cardinality int) {
	tb.Helper()
	_, err := repo.SQL().Exec(`UPDATE usage_events SET
 model = 'model-' || (id % ?), provider = 'provider-' || (id % 7),
 api_group_key = 'key-' || (id % ?), api_key_mask = CASE WHEN id % 3 = 0 THEN '' ELSE 'sk-****' || (id % 11) END,
 auth_index = 'auth-' || (id % ?),
 account_id = CASE WHEN id % 4 = 0 THEN '' ELSE 'acct-' || (id % 13) END,
 source = 'source-' || (id % ?),
 executor_type = CASE WHEN id % 2 = 0 THEN '' ELSE 'executor' END,
 model_alias = 'alias-' || (id % ?), auth_type = 'type-' || (id % 3),
 reasoning_effort = CASE WHEN id % 3 = 0 THEN '' ELSE 'high' END,
 service_tier = CASE WHEN id % 2 = 0 THEN 'default' ELSE 'priority' END`,
		cardinality, cardinality, cardinality, cardinality, cardinality)
	if err != nil {
		tb.Fatal(err)
	}
}

func TestUsageFacetsEquivalent(t *testing.T) {
	t.Parallel()
	repo := performanceRepository(t, 1234)
	seedFacetDimensions(t, repo, 257)
	// Binary ordering, whitespace, empty values, and legacy mask fillers must retain their meanings.
	_, err := repo.SQL().Exec(`UPDATE usage_events SET model = CASE id % 7
 WHEN 0 THEN '' WHEN 1 THEN ' ' WHEN 2 THEN 'Alpha' WHEN 3 THEN 'alpha' WHEN 4 THEN '中文' ELSE model END,
 model_alias = CASE WHEN id % 5 = 0 THEN NULL ELSE model_alias END,
 provider = CASE WHEN id % 3 = 0 THEN 'codex' ELSE provider END,
 effective_service_tier = CASE WHEN id % 3 = 0 THEN 'auto' ELSE '' END,
 response_service_tier = CASE WHEN id % 2 = 0 THEN 'default' ELSE ' Priority ' END`)
	if err != nil {
		t.Fatal(err)
	}
	for _, window := range []struct {
		name, instance string
		from, to       int64
	}{
		{"all", "default", 1700000000000, 1700100000000},
		{"inclusive", "default", 1700000000001, 1700000000001},
		{"partial", "default", 1700000000042, 1700000000823},
		{"empty", "default", 0, 1},
		{"other instance", "missing", 1700000000000, 1700100000000},
		{"reversed", "default", 1700100000000, 1700000000000},
	} {
		t.Run(window.name, func(t *testing.T) {
			want, err := readFacetsIndividually(repo, context.Background(), window.instance, window.from, window.to)
			if err != nil {
				t.Fatal(err)
			}
			got, err := repo.GetUsageFacets(context.Background(), window.instance, window.from, window.to)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("facets differ\ngot: %+v\nwant: %+v", got, want)
			}
			if len(got.AuthIndexes) > 200 {
				t.Fatal("facet cap exceeded")
			}
		})
	}

	const dayMS = int64(24 * 60 * 60 * 1000)
	if _, err := repo.SQL().Exec(`UPDATE usage_events SET timestamp_ms = 1700000000000 + ((id - 1) % 90) * ?`, dayMS); err != nil {
		t.Fatal(err)
	}
	for _, days := range []int64{30, 90} {
		t.Run(fmt.Sprintf("%d days", days), func(t *testing.T) {
			const from = int64(1700000000000)
			to := from + days*dayMS - 1
			want, err := readFacetsIndividually(repo, context.Background(), "default", from, to)
			if err != nil {
				t.Fatal(err)
			}
			got, err := repo.GetUsageFacets(context.Background(), "default", from, to)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("long-window facets differ: %v\ngot: %+v\nwant: %+v", err, got, want)
			}
		})
	}
}

func TestUsageFacetsBoundaryAndMask(t *testing.T) {
	t.Parallel()
	repo := performanceRepository(t, 3)
	_, err := repo.SQL().Exec(`UPDATE usage_events SET model = CASE id WHEN 1 THEN 'z' ELSE 'a' END,
 api_key_mask = CASE id WHEN 1 THEN 'sk-****1' WHEN 2 THEN '' ELSE 'sk-****9' END`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetUsageFacets(context.Background(), "default", 1700000000001, 1700000000003)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Models, []UsageFacetValue{{Value: "a", Requests: 2}, {Value: "z", Requests: 1}}) {
		t.Fatalf("count ordering: %+v", got.Models)
	}
	if !reflect.DeepEqual(got.APIGroupKey, []UsageFacetValue{{Value: "group", Requests: 3, Mask: security.NormalizeMask("sk-****9")}}) {
		t.Fatalf("mask max/normalization: %+v", got.APIGroupKey)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := repo.GetUsageFacets(ctx, "default", 0, 1700100000000); err == nil {
		t.Fatal("canceled read succeeded")
	}
	var missing *Repository
	if _, err := missing.GetUsageFacets(context.Background(), "default", 0, 1); err == nil {
		t.Fatal("uninitialized read succeeded")
	}
}

func TestUsageFacetsCacheCoherence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := performanceRepository(t, 360)
	seedFacetDimensions(t, repo, 19)
	const dayMS = int64(24 * 60 * 60 * 1000)
	base := int64(1700006400000) // UTC midnight
	if _, err := repo.SQL().Exec(`UPDATE usage_events SET timestamp_ms = ? + ((id - 1) % 30) * ? + (id % 1000)`, base, dayMS); err != nil {
		t.Fatal(err)
	}

	assertMatch := func(label string, fromMS, toMS int64) {
		t.Helper()
		want, err := readFacetsIndividually(repo, ctx, "default", fromMS, toMS)
		if err != nil {
			t.Fatalf("%s oracle: %v", label, err)
		}
		got, err := repo.GetUsageFacets(ctx, "default", fromMS, toMS)
		if err != nil {
			t.Fatalf("%s got: %v", label, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s mismatch\ngot:  %+v\nwant: %+v", label, got, want)
		}
	}

	// 1. Cold 30d populates day buckets; 7d sub-window and mid-day slices assemble from cache.
	assertMatch("cold-30d", base, base+30*dayMS-1)
	assertMatch("exact-hit-30d", base, base+30*dayMS-1)
	assertMatch("subwindow-7d", base+10*dayMS, base+17*dayMS-1)
	assertMatch("midday-slivers", base+3*dayMS+12345, base+20*dayMS-54321)

	// 2. Sliding window with empty edges reuses cache, while crossing an event boundary updates.
	assertMatch("slide-empty-right", base, base+30*dayMS+60_000)
	assertMatch("slide-drops-left-event", base+500, base+30*dayMS+60_000)

	// 3. Pure append via InsertUsageEvents incrementally catches up the cached day buckets.
	if _, err := repo.InsertUsageEvents(ctx, []usage.Event{
		{
			InstanceID:  "default",
			EventKey:    "append-facet-1",
			APIGroupKey: "key-brand-new",
			APIKeyMask:  "sk-****new",
			Provider:    "provider-new",
			Model:       "model-brand-new",
			TimestampMS: base + 12*dayMS + 500,
			Generate:    true,
		},
	}); err != nil {
		t.Fatal(err)
	}
	assertMatch("after-append-30d", base, base+30*dayMS-1)
	assertMatch("after-append-7d", base+10*dayMS, base+17*dayMS-1)

	// 4. Raw SQL UPDATE and DELETE invalidate all facet caches immediately.
	if _, err := repo.SQL().Exec(`UPDATE usage_events SET model = 'model-mutated' WHERE event_key = 'append-facet-1'`); err != nil {
		t.Fatal(err)
	}
	assertMatch("after-raw-update", base+10*dayMS, base+17*dayMS-1)
	if _, err := repo.SQL().Exec(`DELETE FROM usage_events WHERE event_key = 'append-facet-1'`); err != nil {
		t.Fatal(err)
	}
	assertMatch("after-raw-delete", base+10*dayMS, base+17*dayMS-1)

	// 5. Rolled-back transaction must not leak uncommitted writes or block subsequent caching.
	tx, err := repo.SQL().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE usage_events SET model = 'rolled-back' WHERE id = 1`); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	assertMatch("after-rollback", base, base+30*dayMS-1)
}

func TestUsageReadPoolIsolatesReadsFromWriterPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// In-memory databases fall back to db.SQL.
	memDB, err := Open(ctx, "file:usage_read_pool_mem?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer memDB.Close()
	if memDB.ReadSQL() != memDB.SQL {
		t.Fatal("in-memory database should reuse db.SQL for ReadSQL")
	}

	// File-backed WAL databases open a dedicated read-only pool.
	dbPath := filepath.Join(t.TempDir(), "isolated.db")
	db, err := Open(ctx, dbPath, WithSQLiteTuning(SQLiteTuning{CacheSizeMB: 512, MmapSizeMB: 16}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	readPool := db.ReadSQL()
	if readPool == nil || readPool == db.SQL {
		t.Fatalf("expected dedicated file-backed ReadSQL pool, got %v", readPool)
	}
	var cacheSize int
	if err := readPool.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cacheSize); err != nil || cacheSize != -256*1024 {
		t.Fatalf("read pool cache_size = %d (err=%v), want -262144", cacheSize, err)
	}
	if _, err := db.SQL.ExecContext(ctx, `INSERT INTO cpa_instances
		(id, name, base_url, usage_addr, management_key_ciphertext, management_key_nonce, status, created_at, updated_at)
		VALUES ('default', 'Default', 'http://localhost', 'localhost', x'00', x'00', 'ok', 0, 0)`); err != nil {
		t.Fatal(err)
	}

	repo := New(db)
	if _, err := repo.InsertUsageEvents(ctx, []usage.Event{
		{InstanceID: "default", EventKey: "seed-1", Model: "gpt-5", Provider: "codex", TimestampMS: 1700006400100, Generate: true},
		{InstanceID: "default", EventKey: "seed-2", Model: "gpt-5", Provider: "codex", TimestampMS: 1700006400200, Generate: true},
	}); err != nil {
		t.Fatal(err)
	}

	// query_only=1 and mode=ro must reject writes on the usage read pool.
	if _, err := readPool.ExecContext(ctx, `DELETE FROM usage_events`); err == nil {
		t.Fatal("expected ReadSQL to reject DELETE under query_only=1")
	}

	// Hold an active reader cursor on ReadSQL while writing on db.SQL.
	rows, err := readPool.QueryContext(ctx, `SELECT id, model FROM usage_events ORDER BY id ASC`)
	if err != nil {
		t.Fatalf("open reader cursor: %v", err)
	}
	if !rows.Next() {
		rows.Close()
		t.Fatal("expected at least one row on reader cursor")
	}

	writeCtx, cancelWrite := context.WithTimeout(ctx, 3*time.Second)
	defer cancelWrite()
	if _, err := repo.InsertUsageEvents(writeCtx, []usage.Event{
		{InstanceID: "default", EventKey: "concurrent-write", Model: "claude-4", Provider: "claude", TimestampMS: 1700006400300, Generate: true},
	}); err != nil {
		rows.Close()
		t.Fatalf("InsertUsageEvents blocked by open ReadSQL cursor: %v", err)
	}
	if _, err := repo.RecordAuditEvent(writeCtx, AuditEvent{
		Action:     "auth.login",
		TargetType: "session",
		TargetID:   "test",
		Result:     "success",
	}); err != nil {
		rows.Close()
		t.Fatalf("RecordAuditEvent blocked by open ReadSQL cursor: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}

	// Subsequent reads on ReadSQL observe the committed writes immediately.
	page, err := repo.ListUsageEvents(ctx, UsageEventFilter{InstanceID: "default", Limit: 10})
	if err != nil || len(page.Items) != 3 || page.Items[0].EventKey != "concurrent-write" {
		t.Fatalf("ListUsageEvents after concurrent write = %+v, err=%v", page.Items, err)
	}
	facets, err := repo.GetUsageFacets(ctx, "default", 1700006400000, 1700006401000)
	if err != nil || len(facets.Models) != 2 {
		t.Fatalf("GetUsageFacets after concurrent write = %+v, err=%v", facets.Models, err)
	}
}

func TestUsageFacetInFlightDeduplicationAndCancellation(t *testing.T) {
	t.Parallel()
	repo := performanceRepository(t, 5)
	key := facetInFlightKey{instanceID: "default", fromMS: 1000, toMS: 2000, dirtySeq: 1}

	// 1. Three concurrent identical callers share a single execution and get isolated clones.
	t.Run("dedup-shared-scan", func(t *testing.T) {
		var runs atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		fn := func(scanCtx context.Context) (UsageFacets, bool, uint64, error) {
			if runs.Add(1) == 1 {
				close(started)
			}
			<-release
			res := emptyUsageFacets()
			res.Models = []UsageFacetValue{{Value: "gpt-5", Requests: 42}}
			return res, true, 7, nil
		}

		const callers = 3
		results := make([]UsageFacets, callers)
		leaders := make([]bool, callers)
		errs := make([]error, callers)
		var wg sync.WaitGroup
		wg.Add(callers)

		// Start caller 0 first so the in-flight entry is definitely registered before followers join.
		go func() {
			defer wg.Done()
			results[0], leaders[0], _, _, errs[0] = repo.runFacetScanDeduped(context.Background(), key, fn)
		}()
		<-started
		for i := 1; i < callers; i++ {
			idx := i
			go func() {
				defer wg.Done()
				results[idx], leaders[idx], _, _, errs[idx] = repo.runFacetScanDeduped(context.Background(), key, fn)
			}()
		}

		// Wait until both followers have registered on the shared in-flight call.
		for {
			repo.cache.mu.Lock()
			call := repo.cache.facetInFlight[key]
			refs := 0
			if call != nil {
				refs = call.refs
			}
			repo.cache.mu.Unlock()
			if refs == callers {
				break
			}
			time.Sleep(time.Millisecond)
		}
		close(release)
		wg.Wait()

		if gotRuns := runs.Load(); gotRuns != 1 {
			t.Fatalf("expected 1 scan execution for %d callers, got %d", callers, gotRuns)
		}
		leaderCount := 0
		for i := 0; i < callers; i++ {
			if errs[i] != nil {
				t.Fatalf("caller %d failed: %v", i, errs[i])
			}
			if leaders[i] {
				leaderCount++
			}
			if len(results[i].Models) != 1 || results[i].Models[0].Value != "gpt-5" {
				t.Fatalf("caller %d unexpected facets: %+v", i, results[i].Models)
			}
		}
		if leaderCount != 1 {
			t.Fatalf("expected exactly 1 leader, got %d", leaderCount)
		}
		// Mutating one caller's result must not mutate another's.
		results[0].Models[0].Value = "mutated"
		if results[1].Models[0].Value != "gpt-5" {
			t.Fatalf("shared slice leaked across deduped callers: %+v", results[1].Models)
		}
	})

	// 2. Canceling one waiter keeps the scan alive for surviving waiters.
	t.Run("partial-cancel-keeps-scan-alive", func(t *testing.T) {
		key2 := facetInFlightKey{instanceID: "default", fromMS: 2000, toMS: 3000, dirtySeq: 1}
		started := make(chan struct{})
		release := make(chan struct{})
		var scanCanceled atomic.Bool
		fn := func(scanCtx context.Context) (UsageFacets, bool, uint64, error) {
			close(started)
			select {
			case <-release:
				res := emptyUsageFacets()
				res.Models = []UsageFacetValue{{Value: "survivor", Requests: 1}}
				return res, true, 9, nil
			case <-scanCtx.Done():
				scanCanceled.Store(true)
				return emptyUsageFacets(), false, 0, scanCtx.Err()
			}
		}

		ctx1, cancel1 := context.WithCancel(context.Background())
		errCh1 := make(chan error, 1)
		go func() {
			_, _, _, _, err := repo.runFacetScanDeduped(ctx1, key2, fn)
			errCh1 <- err
		}()
		<-started

		resCh2 := make(chan UsageFacets, 1)
		errCh2 := make(chan error, 1)
		go func() {
			facets, _, _, _, err := repo.runFacetScanDeduped(context.Background(), key2, fn)
			resCh2 <- facets
			errCh2 <- err
		}()
		for {
			repo.cache.mu.Lock()
			call := repo.cache.facetInFlight[key2]
			refs := 0
			if call != nil {
				refs = call.refs
			}
			repo.cache.mu.Unlock()
			if refs == 2 {
				break
			}
			time.Sleep(time.Millisecond)
		}

		cancel1()
		if err := <-errCh1; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled caller err = %v, want context.Canceled", err)
		}
		if scanCanceled.Load() {
			t.Fatal("scan context was canceled while another waiter was still active")
		}
		close(release)
		if err := <-errCh2; err != nil {
			t.Fatalf("surviving waiter failed: %v", err)
		}
		got := <-resCh2
		if len(got.Models) != 1 || got.Models[0].Value != "survivor" {
			t.Fatalf("surviving waiter got unexpected facets: %+v", got.Models)
		}
	})

	// 3. Canceling the sole waiter cancels the underlying scan and evicts the key.
	t.Run("all-waiters-cancel-aborts-scan", func(t *testing.T) {
		key3 := facetInFlightKey{instanceID: "default", fromMS: 3000, toMS: 4000, dirtySeq: 1}
		started := make(chan struct{})
		aborted := make(chan struct{})
		fn := func(scanCtx context.Context) (UsageFacets, bool, uint64, error) {
			close(started)
			<-scanCtx.Done()
			close(aborted)
			return emptyUsageFacets(), false, 0, scanCtx.Err()
		}

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, _, _, _, err := repo.runFacetScanDeduped(ctx, key3, fn)
			errCh <- err
		}()
		<-started
		cancel()
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("sole canceled caller err = %v, want context.Canceled", err)
		}
		select {
		case <-aborted:
		case <-time.After(2 * time.Second):
			t.Fatal("underlying scan was not canceled after last waiter canceled")
		}
		// Subsequent caller must start fresh and succeed.
		got, _, _, _, err := repo.runFacetScanDeduped(context.Background(), key3, func(scanCtx context.Context) (UsageFacets, bool, uint64, error) {
			res := emptyUsageFacets()
			res.Models = []UsageFacetValue{{Value: "fresh", Requests: 3}}
			return res, true, 10, nil
		})
		if err != nil || len(got.Models) != 1 || got.Models[0].Value != "fresh" {
			t.Fatalf("subsequent call after eviction = %+v, err=%v", got.Models, err)
		}
	})
}

func TestUsageFacetDayBucketsSurviveConcurrentAppend(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := performanceRepository(t, 60)
	seedFacetDimensions(t, repo, 7)
	base := int64(1700006400000) // UTC midnight
	if _, err := repo.SQL().Exec(`UPDATE usage_events SET timestamp_ms = ? + ((id - 1) % 3) * ? + (id % 1000)`, base, DayBucketMS); err != nil {
		t.Fatal(err)
	}

	fromMS := base
	toMS := base + 3*DayBucketMS - 1
	firstDay, lastDay, ok := wholeUTCDaysInside(fromMS, toMS)
	if !ok {
		t.Fatal("expected whole UTC days inside 3-day window")
	}

	// Simulate an append landing after maxID is captured and while scanFacetsRange executes.
	snapScanBefore, hasGate := repo.mutationSnap()
	if !hasGate || snapScanBefore.activeWriters != 0 {
		t.Fatalf("unexpected initial snap: %+v hasGate=%v", snapScanBefore, hasGate)
	}
	var maxID int64
	if err := repo.ReadSQL().QueryRowContext(ctx,
		`SELECT COALESCE(MAX(id), 0) FROM usage_events WHERE instance_id = ?`, "default").Scan(&maxID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.InsertUsageEvents(ctx, []usage.Event{
		{
			InstanceID:  "default",
			EventKey:    "concurrent-append-mid-scan",
			AccountID:   "account-concurrent",
			APIGroupKey: "key-concurrent",
			APIKeyMask:  "sk-****con",
			Provider:    "provider-concurrent",
			Model:       "model-concurrent",
			TimestampMS: base + DayBucketMS + 500,
			Generate:    true,
		},
	}); err != nil {
		t.Fatal(err)
	}

	dayBuckets := make(map[int64]*facetDayBucket, 3)
	totals := newFacetDimCounts()
	if err := repo.scanFacetsRange(ctx, "default", fromMS, toMS, &totals, dayBuckets, firstDay, lastDay, maxID); err != nil {
		t.Fatal(err)
	}
	// dayBuckets must exclude rows with id > maxID so catch-up does not double count them.
	if bucket := dayBuckets[firstDay+1]; bucket != nil && bucket.counts[0]["model-concurrent"] != nil {
		t.Fatal("dayBuckets included row past maxDayID")
	}

	snapScanAfter, _ := repo.mutationSnap()
	if snapScanAfter.usageAppendSeq == snapScanBefore.usageAppendSeq {
		t.Fatal("expected usageAppendSeq to advance after InsertUsageEvents")
	}
	if snapScanAfter.usageDirtySeq != snapScanBefore.usageDirtySeq {
		t.Fatal("append unexpectedly bumped usageDirtySeq")
	}
	repo.storeFacetDayBuckets("default", firstDay, lastDay, dayBuckets, maxID, snapScanBefore)

	// Next GetUsageFacets must catch up the concurrent append incrementally from watermarkID
	// and match the independent grouped SQL oracle exactly (zero missing, zero double-counted).
	want, err := readFacetsIndividually(repo, ctx, "default", fromMS, toMS)
	if err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetUsageFacets(ctx, "default", fromMS, toMS)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("facets after mid-scan append catch-up mismatch\ngot:  %+v\nwant: %+v", got, want)
	}
	repo.cache.mu.Lock()
	idx := repo.cache.facetDays["default"]
	caughtUpWatermark := int64(0)
	if idx != nil {
		caughtUpWatermark = idx.watermarkID
	}
	repo.cache.mu.Unlock()
	if caughtUpWatermark <= maxID {
		t.Fatalf("expected day index watermarkID to advance past %d, got %d", maxID, caughtUpWatermark)
	}

	// Follower arriving after an append while an older scan is in flight must not return stale data.
	repo.cache.mu.Lock()
	clear(repo.cache.facetExact)
	clear(repo.cache.facetDays)
	repo.cache.mu.Unlock()

	snapStale, _ := repo.mutationSnap()
	staleKey := facetInFlightKey{instanceID: "default", fromMS: fromMS, toMS: toMS, dirtySeq: snapStale.usageDirtySeq}
	staleCall := &facetInFlightCall{done: make(chan struct{}), refs: 1, cancel: func() {}}
	repo.cache.mu.Lock()
	repo.cache.facetInFlight[staleKey] = staleCall
	repo.cache.mu.Unlock()

	// Append a brand-new row after the stale leader "started".
	if _, err := repo.InsertUsageEvents(ctx, []usage.Event{
		{
			InstanceID:  "default",
			EventKey:    "follower-fresh-row",
			APIGroupKey: "key-follower",
			Provider:    "provider-follower",
			Model:       "model-follower-fresh",
			TimestampMS: base + 2*DayBucketMS + 500,
			Generate:    true,
		},
	}); err != nil {
		t.Fatal(err)
	}

	followerCh := make(chan UsageFacets, 1)
	followerErrCh := make(chan error, 1)
	go func() {
		f, err := repo.GetUsageFacets(ctx, "default", fromMS, toMS)
		followerCh <- f
		followerErrCh <- err
	}()
	for {
		repo.cache.mu.Lock()
		refs := staleCall.refs
		repo.cache.mu.Unlock()
		if refs == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	// Finish the stale leader with pre-append exactAppendSeq so follower must refresh.
	staleRes := emptyUsageFacets()
	staleRes.Models = []UsageFacetValue{{Value: "stale-only", Requests: 1}}
	staleCall.facets = staleRes
	staleCall.hasExactAppendSeq = true
	staleCall.exactAppendSeq = snapStale.usageAppendSeq
	repo.cache.mu.Lock()
	staleCall.finished = true
	delete(repo.cache.facetInFlight, staleKey)
	repo.cache.mu.Unlock()
	close(staleCall.done)

	if err := <-followerErrCh; err != nil {
		t.Fatalf("follower GetUsageFacets failed: %v", err)
	}
	followerGot := <-followerCh
	wantFollower, err := readFacetsIndividually(repo, ctx, "default", fromMS, toMS)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(followerGot, wantFollower) {
		t.Fatalf("follower returned stale facets after concurrent append\ngot:  %+v\nwant: %+v", followerGot, wantFollower)
	}
}

func BenchmarkUsageFacetsStrategies(b *testing.B) {
	for _, cardinality := range []int{20, 10000} {
		b.Run(fmt.Sprintf("cardinality-%d", cardinality), func(b *testing.B) {
			repo := performanceRepository(b, 100000)
			seedFacetDimensions(b, repo, cardinality)
			for _, strategy := range []struct {
				name string
				read func(*Repository, context.Context, string, int64, int64) (UsageFacets, error)
			}{
				{"grouped", readFacetsIndividually}, {"single-pass", (*Repository).GetUsageFacets},
			} {
				b.Run(strategy.name, func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						if _, err := strategy.read(repo, context.Background(), "default", 1700000000000, 1700100000000); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}

func BenchmarkUsageFacetsNarrowWindow(b *testing.B) {
	repo := performanceRepository(b, 100000)
	seedFacetDimensions(b, repo, 10000)
	for _, strategy := range []struct {
		name string
		read func(*Repository, context.Context, string, int64, int64) (UsageFacets, error)
	}{
		{"grouped", readFacetsIndividually}, {"single-pass", (*Repository).GetUsageFacets},
	} {
		b.Run(strategy.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := strategy.read(repo, context.Background(), "default", 1700000000000, 1700000001000); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
