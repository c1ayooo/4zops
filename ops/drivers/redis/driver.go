// Package redis registers the Redis driver. A consumer imports this package
// and calls ops.RegisterDBDriver(redis.Driver()) once at assembly time.
//
// Adapted from the 4zreco project's dbclient Redis path (snapshot of
// 2026-09-15, Apache-2.0), same author; this repository is released with
// 4zrcin under AGPL-3.0.
package redis

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/c1ayooo/4zops/ops"
	redisdrv "github.com/redis/go-redis/v9"
)

type driver struct{}

// Driver returns the Redis database driver for ops.RegisterDBDriver.
func Driver() ops.DBDriver { return driver{} }

func (driver) Kind() ops.Kind { return ops.KindRedis }

func clientFor(c ops.Connection, cred ops.Credential, dialer ops.Dialer, db int) *redisdrv.Client {
	opts := &redisdrv.Options{
		Addr:          c.Address(),
		Username:      c.Username(),
		Password:      cred.Password,
		DB:            db,
		DialTimeout:   8 * time.Second,
		ReadTimeout:   10 * time.Second,
		WriteTimeout:  8 * time.Second,
		DialerRetries: 1,
	}
	if dialer != nil {
		opts.Dialer = dialer.DialContext
	}
	return redisdrv.NewClient(opts)
}

func resolveDB(c ops.Connection, target string) (int, error) {
	value := target
	if value == "" {
		value = c.Database()
	}
	if value == "" {
		return 0, nil
	}
	if err := ops.ValidateDatabaseName(ops.KindRedis, value); err != nil {
		return 0, err
	}
	db, err := strconv.Atoi(strings.TrimPrefix(value, "db"))
	if err != nil {
		return 0, fmt.Errorf("redis 数据库编号无效: %w", err)
	}
	return db, nil
}

func (driver) Probe(ctx context.Context, req ops.DBRequest) (string, error) {
	client := clientFor(req.Connection, req.Credential, req.Dialer, 0)
	defer client.Close()
	info, err := client.Info(ctx, "server").Result()
	if err != nil {
		return "", redisProbeError(err)
	}
	version := redisVersion(info)
	if version == "" {
		return "", &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: errors.New("INFO server 没有 redis_version")}
	}
	return "redis " + version, nil
}

func redisVersion(info string) string {
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "redis_version:"); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func redisProbeError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &ops.ProbeError{Failure: ops.ProbeFailureTimeout, Err: err}
	}
	if redisdrv.IsAuthError(err) {
		return &ops.ProbeError{Failure: ops.ProbeFailureAuth, Err: err}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return &ops.ProbeError{Failure: ops.ProbeFailureNetwork, Err: err}
	}
	return &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: err}
}

func (driver) Databases(ctx context.Context, req ops.DBRequest) (*ops.Catalog, error) {
	client := clientFor(req.Connection, req.Credential, req.Dialer, 0)
	defer client.Close()
	info, err := client.Info(ctx, "keyspace").Result()
	if err != nil {
		return nil, fmt.Errorf("读取 Redis 键空间失败: %w", err)
	}
	items := parseKeyspace(info)
	catalog := &ops.Catalog{Level: ops.CatalogLevelDatabases, Items: items}
	if len(items) == 0 {
		catalog.Note = "当前没有非空数据库"
	}
	return catalog, nil
}

func (driver) Tables(_ context.Context, _ ops.DBRequest, _, _ string) (*ops.Catalog, error) {
	return nil, fmt.Errorf("%w: Redis 没有表层级，请按键浏览", ops.ErrUnsupported)
}

func (driver) Columns(_ context.Context, _ ops.DBRequest, _, _, _ string) (*ops.Catalog, error) {
	return nil, fmt.Errorf("%w: Redis 没有列层级，请按键浏览", ops.ErrUnsupported)
}

func (driver) ReadOnlyQuery(_ context.Context, _ ops.DBRequest, _ string) (*ops.BrowseResult, error) {
	return nil, fmt.Errorf("%w: Redis 不支持 SQL 查询，请按键浏览", ops.ErrUnsupported)
}

func (driver) Execute(_ context.Context, _ ops.DBRequest, _ string) (*ops.QueryResult, error) {
	return nil, fmt.Errorf("%w: Redis 不支持 SQL 查询，请按键浏览", ops.ErrUnsupported)
}

func (driver) Browse(ctx context.Context, req ops.DBRequest, target ops.BrowseTarget, limit, offset int) (*ops.BrowseResult, error) {
	if err := target.Validate(ops.KindRedis); err != nil {
		return nil, err
	}
	limit, _, _ = ops.ClampBrowse(limit, offset)
	db, err := resolveDB(req.Connection, target.Database)
	if err != nil {
		return nil, err
	}
	pattern := target.Name
	if pattern == "" {
		pattern = "*"
	}
	client := clientFor(req.Connection, req.Credential, req.Dialer, db)
	defer client.Close()
	result := &ops.BrowseResult{Columns: []string{"键", "类型", "TTL", "值"}}
	skipped := 0
	skippedOffset := 0
	var cursor uint64
	for len(result.Rows) < limit {
		keys, next, err := client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return nil, fmt.Errorf("扫描键失败: %w", err)
		}
		for _, key := range keys {
			if skippedOffset < offset {
				skippedOffset++
				continue
			}
			if len(result.Rows) >= limit {
				result.RowsTruncated = true
				break
			}
			kind, err := client.Type(ctx, key).Result()
			if err != nil {
				skipped++
				continue
			}
			value, err := redisSampleValue(ctx, client, key, kind)
			if err != nil {
				skipped++
				continue
			}
			ttl, err := client.TTL(ctx, key).Result()
			if err != nil {
				skipped++
				continue
			}
			text, truncated := ops.TruncateCell(value)
			if truncated {
				result.CellsTruncated = true
			}
			result.Rows = append(result.Rows, []string{key, kind, ttlText(ttl), text})
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	if len(result.Rows) >= limit {
		result.RowsTruncated = true
	}
	result.Note = fmt.Sprintf("SCAN 采样，最多 %d 个键", limit)
	if offset > 0 {
		result.Note = fmt.Sprintf("%s；已跳过前 %d 个键（SCAN 顺序不保证稳定）", result.Note, offset)
	}
	if skipped > 0 {
		result.Note = fmt.Sprintf("%s；%d 个键在采样时读取失败，已跳过", result.Note, skipped)
	}
	result.Note = ops.BrowseNote(result.Note, result, limit)
	return result, nil
}

func parseKeyspace(info string) []ops.CatalogItem {
	items := []ops.CatalogItem{}
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		name, rest, ok := strings.Cut(line, ":")
		if !ok || !strings.HasPrefix(name, "db") {
			continue
		}
		index := strings.TrimPrefix(name, "db")
		if index == "" || strings.Trim(index, "0123456789") != "" {
			continue
		}
		var keys int64
		for _, field := range strings.Split(rest, ",") {
			if value, ok := strings.CutPrefix(field, "keys="); ok {
				keys, _ = strconv.ParseInt(value, 10, 64)
			}
		}
		items = append(items, ops.CatalogItem{Name: name, Rows: keys})
	}
	return items
}

func ttlText(ttl time.Duration) string {
	switch {
	case ttl == -2:
		return "已过期"
	case ttl < 0:
		return "永不过期"
	default:
		return ttl.String()
	}
}

func redisSampleValue(ctx context.Context, client *redisdrv.Client, key, kind string) (string, error) {
	const maxItems = 10
	switch kind {
	case "string":
		return client.Get(ctx, key).Result()
	case "list":
		values, err := client.LRange(ctx, key, 0, maxItems-1).Result()
		if err != nil {
			return "", err
		}
		return strings.Join(values, " | "), nil
	case "set":
		values, err := client.SRandMemberN(ctx, key, maxItems).Result()
		if err != nil {
			return "", err
		}
		return strings.Join(values, " | "), nil
	case "zset":
		values, err := client.ZRangeWithScores(ctx, key, 0, maxItems-1).Result()
		if err != nil {
			return "", err
		}
		parts := make([]string, 0, len(values))
		for _, item := range values {
			parts = append(parts, fmt.Sprintf("%v(%v)", item.Member, item.Score))
		}
		return strings.Join(parts, " | "), nil
	case "hash":
		pairs, _, err := client.HScan(ctx, key, 0, "*", maxItems).Result()
		if err != nil {
			return "", err
		}
		parts := make([]string, 0, maxItems)
		for i := 0; i+1 < len(pairs) && len(parts) < maxItems; i += 2 {
			parts = append(parts, pairs[i]+"="+pairs[i+1])
		}
		return strings.Join(parts, " | "), nil
	case "stream":
		messages, err := client.XRangeN(ctx, key, "-", "+", maxItems).Result()
		if err != nil {
			return "", err
		}
		parts := make([]string, 0, len(messages))
		for _, message := range messages {
			parts = append(parts, message.ID)
		}
		return strings.Join(parts, " | "), nil
	default:
		return "(" + kind + " 类型，值不采样)", nil
	}
}
