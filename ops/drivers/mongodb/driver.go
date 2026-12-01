// Package mongodb registers the MongoDB driver. A consumer imports this
// package and calls ops.RegisterDBDriver(mongodb.Driver()) once at assembly
// time.
//
// Adapted from the 4zreco project's dbclient MongoDB path (snapshot of
// 2026-09-15, Apache-2.0), same author; this repository is released with
// 4zrcin under AGPL-3.0.
package mongodb

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/c1ayooo/4zops/ops"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type driver struct{}

// Driver returns the MongoDB database driver for ops.RegisterDBDriver.
func Driver() ops.DBDriver { return driver{} }

func (driver) Kind() ops.Kind { return ops.KindMongoDB }

func clientFor(c ops.Connection, cred ops.Credential, dialer ops.Dialer) (*mongo.Client, error) {
	uri := "mongodb://" + net.JoinHostPort(c.Host(), strconv.Itoa(c.Port()))
	opts := options.Client().
		ApplyURI(uri).
		SetConnectTimeout(8 * time.Second).
		SetServerSelectionTimeout(8 * time.Second).
		SetSocketTimeout(10 * time.Second)
	if c.Username() != "" || cred.Password != "" {
		auth := options.Credential{Username: c.Username(), Password: cred.Password}
		if c.Database() != "" {
			auth.AuthSource = c.Database()
		}
		opts = opts.SetAuth(auth)
	}
	// The connection's TLS option decides the transport: off dials plaintext,
	// verify checks the server against the system roots, and skip-verify only
	// runs when the operator explicitly chose it for a self-signed lab target.
	switch c.TLS() {
	case ops.TLSVerify:
		opts = opts.SetTLSConfig(&tls.Config{})
	case ops.TLSSkipVerify:
		opts = opts.SetTLSConfig(&tls.Config{InsecureSkipVerify: true})
	}
	if dialer != nil {
		opts = opts.SetDialer(dialer)
	}
	return mongo.Connect(context.Background(), opts)
}

func (driver) Probe(ctx context.Context, req ops.DBRequest) (string, error) {
	client, err := clientFor(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return "", &ops.ProbeError{Failure: ops.ProbeFailureNetwork, Err: err}
	}
	defer client.Disconnect(context.Background())
	var info bson.M
	if err := client.Database("admin").RunCommand(ctx, bson.D{{Key: "buildInfo", Value: 1}}).Decode(&info); err != nil {
		return "", mongoProbeError(err)
	}
	version, _ := info["version"].(string)
	if version == "" {
		return "", &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: errors.New("buildInfo 没有 version")}
	}
	return "mongodb " + version, nil
}

func mongoProbeError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || mongo.IsTimeout(err) {
		return &ops.ProbeError{Failure: ops.ProbeFailureTimeout, Err: err}
	}
	var commandErr mongo.CommandError
	if errors.As(err, &commandErr) {
		if commandErr.Code == 13 || commandErr.Code == 18 {
			return &ops.ProbeError{Failure: ops.ProbeFailureAuth, Err: err}
		}
		return &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: err}
	}
	if mongo.IsNetworkError(err) {
		return &ops.ProbeError{Failure: ops.ProbeFailureNetwork, Err: err}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return &ops.ProbeError{Failure: ops.ProbeFailureNetwork, Err: err}
	}
	return &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: err}
}

func (driver) Databases(ctx context.Context, req ops.DBRequest) (*ops.Catalog, error) {
	client, err := clientFor(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer client.Disconnect(context.Background())
	names, err := client.ListDatabaseNames(ctx, bson.D{})
	if err != nil {
		return nil, fmt.Errorf("列出数据库失败: %w", err)
	}
	items := make([]ops.CatalogItem, 0, len(names))
	for _, name := range names {
		items = append(items, ops.CatalogItem{Name: name})
	}
	return &ops.Catalog{Level: ops.CatalogLevelDatabases, Items: items}, nil
}

func (driver) Tables(ctx context.Context, req ops.DBRequest, database, _ string) (*ops.Catalog, error) {
	client, err := clientFor(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer client.Disconnect(context.Background())
	names, err := client.Database(database).ListCollectionNames(ctx, bson.D{})
	if err != nil {
		return nil, fmt.Errorf("列出集合失败: %w", err)
	}
	items := make([]ops.CatalogItem, 0, len(names))
	countsFailed := false
	for _, name := range names {
		count, err := client.Database(database).Collection(name).EstimatedDocumentCount(ctx)
		if err != nil {
			count = 0
			countsFailed = true
		}
		items = append(items, ops.CatalogItem{Name: name, Rows: count})
	}
	catalog := &ops.Catalog{Level: ops.CatalogLevelTables, Items: items, Note: "行数为服务端估算"}
	if countsFailed {
		catalog.Note = "行数为服务端估算；部分集合的行数不可用"
	}
	return catalog, nil
}

const columnSample = 50

func (driver) Columns(ctx context.Context, req ops.DBRequest, database, _ string, collection string) (*ops.Catalog, error) {
	client, err := clientFor(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer client.Disconnect(context.Background())
	cursor, err := client.Database(database).Collection(collection).Find(ctx, bson.D{}, options.Find().SetLimit(columnSample))
	if err != nil {
		return nil, fmt.Errorf("采样字段失败: %w", err)
	}
	defer cursor.Close(ctx)
	seen := map[string]bool{}
	fields := []string{}
	for cursor.Next(ctx) {
		var doc bson.M
		if err := cursor.Decode(&doc); err != nil {
			return nil, err
		}
		for key := range doc {
			if !seen[key] {
				seen[key] = true
				fields = append(fields, key)
			}
		}
	}
	if err := cursor.Err(); err != nil {
		return nil, err
	}
	sort.Strings(fields)
	items := make([]ops.CatalogItem, 0, len(fields))
	for _, field := range fields {
		items = append(items, ops.CatalogItem{Name: field})
	}
	catalog := &ops.Catalog{Level: ops.CatalogLevelColumns, Items: items}
	if len(items) == 0 {
		catalog.Note = "集合为空，无法采样字段"
	} else {
		catalog.Note = fmt.Sprintf("从最多 %d 条文档采样顶层字段", columnSample)
	}
	return catalog, nil
}

func (driver) Browse(ctx context.Context, req ops.DBRequest, target ops.BrowseTarget, limit, offset int) (*ops.BrowseResult, error) {
	limit, offset, _ = ops.ClampBrowse(limit, offset)
	client, err := clientFor(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer client.Disconnect(context.Background())
	cursor, err := client.Database(target.Database).Collection(target.Name).Find(ctx, bson.D{},
		options.Find().SetLimit(int64(limit+1)).SetSkip(int64(offset)))
	if err != nil {
		return nil, fmt.Errorf("查询失败: %w", err)
	}
	defer cursor.Close(ctx)
	docs := make([]bson.M, 0, limit+1)
	for cursor.Next(ctx) {
		var doc bson.M
		if err := cursor.Decode(&doc); err != nil {
			return nil, err
		}
		docs = append(docs, doc)
		if len(docs) > limit {
			break
		}
	}
	if err := cursor.Err(); err != nil {
		return nil, err
	}
	result := &ops.BrowseResult{}
	result.RowsTruncated = len(docs) > limit
	if result.RowsTruncated {
		docs = docs[:limit]
	}
	index := map[string]int{}
	columns := []string{}
	for _, doc := range docs {
		for key := range doc {
			if _, ok := index[key]; !ok {
				index[key] = len(columns)
				columns = append(columns, key)
			}
		}
	}
	result.Columns = columns
	for _, doc := range docs {
		row := make([]string, len(columns))
		for key, value := range doc {
			text, truncated := ops.TruncateCell(bsonToString(value))
			row[index[key]] = text
			if truncated {
				result.CellsTruncated = true
			}
		}
		result.Rows = append(result.Rows, row)
	}
	result.Note = fmt.Sprintf("只读浏览，返回 %d 条文档", len(result.Rows))
	result.Note = ops.BrowseNote(result.Note, result, limit)
	return result, nil
}

func (driver) ReadOnlyQuery(_ context.Context, _ ops.DBRequest, _ string) (*ops.BrowseResult, error) {
	return nil, fmt.Errorf("%w: MongoDB 不支持 SQL 查询，请浏览集合", ops.ErrUnsupported)
}

func (driver) Execute(_ context.Context, _ ops.DBRequest, _ string) (*ops.QueryResult, error) {
	return nil, fmt.Errorf("%w: MongoDB 不支持 SQL 查询，请浏览集合", ops.ErrUnsupported)
}

func bsonToString(value any) string {
	switch x := value.(type) {
	case nil:
		return ""
	case string:
		return x
	case bson.M, bson.D, bson.A:
		encoded, err := bson.MarshalExtJSON(x, false, false)
		if err == nil {
			return string(encoded)
		}
	}
	return fmt.Sprintf("%v", value)
}
