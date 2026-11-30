// Package mysql registers the MySQL driver. A consumer imports this package
// and calls ops.RegisterDBDriver(mysql.Driver()) once at assembly time.
//
// Adapted from the 4zreco project's dbclient MySQL path (snapshot of
// 2026-09-15, Apache-2.0), same author; this repository is released with
// 4zrcin under AGPL-3.0.
package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/c1ayooo/4zops/ops"
	"github.com/c1ayooo/4zops/ops/internal/dbutil"
	mysqldrv "github.com/go-sql-driver/mysql"
)

// driver implements ops.DBDriver. The zero value is stateless.
type driver struct{}

// Driver returns the MySQL database driver for ops.RegisterDBDriver.
func Driver() ops.DBDriver { return driver{} }

func (driver) Kind() ops.Kind { return ops.KindMySQL }

// dialSeq names each injected dialer. go-sql-driver resolves custom networks
// through a process-global registry that has no removal API, so a dialer-backed
// handle registers one small closure under a fresh name; handles are bounded and
// long-lived, and direct handles keep using the built-in "tcp".
var dialSeq atomic.Uint64

func configFor(c ops.Connection, cred ops.Credential, dialer ops.Dialer) *mysqldrv.Config {
	cfg := mysqldrv.NewConfig()
	cfg.User = c.Username()
	cfg.Passwd = cred.Password
	cfg.Net = "tcp"
	cfg.Addr = c.Address()
	cfg.DBName = c.Database()
	cfg.Timeout = 8 * time.Second
	cfg.ReadTimeout = 10 * time.Second
	cfg.WriteTimeout = 8 * time.Second
	cfg.ParseTime = true
	if dialer != nil {
		network := fmt.Sprintf("ops-%d", dialSeq.Add(1))
		mysqldrv.RegisterDialContext(network, func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", addr)
		})
		cfg.Net = network
	}
	return cfg
}

func open(c ops.Connection, cred ops.Credential, dialer ops.Dialer) (*sql.DB, error) {
	connector, err := mysqldrv.NewConnector(configFor(c, cred, dialer))
	if err != nil {
		return nil, fmt.Errorf("mysql 连接配置无效: %w", err)
	}
	return sql.OpenDB(connector), nil
}

func (driver) Probe(ctx context.Context, req ops.DBRequest) (string, error) {
	db, err := open(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return "", &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: err}
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var version string
	if err := db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		return "", mysqlProbeError(err)
	}
	return version, nil
}

func mysqlProbeError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &ops.ProbeError{Failure: ops.ProbeFailureTimeout, Err: err}
	}
	var mysqlErr *mysqldrv.MySQLError
	if errors.As(err, &mysqlErr) {
		switch mysqlErr.Number {
		case 1045, 1044, 1142, 1049:
			return &ops.ProbeError{Failure: ops.ProbeFailureAuth, Err: err}
		default:
			return &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: err}
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return &ops.ProbeError{Failure: ops.ProbeFailureNetwork, Err: err}
	}
	return &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: err}
}

func (driver) Databases(ctx context.Context, req ops.DBRequest) (*ops.Catalog, error) {
	db, err := open(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	rows, err := db.QueryContext(ctx, "SELECT schema_name FROM information_schema.schemata ORDER BY schema_name")
	if err != nil {
		return nil, fmt.Errorf("列出数据库失败: %w", err)
	}
	defer rows.Close()
	items := []ops.CatalogItem{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		items = append(items, ops.CatalogItem{Name: name})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &ops.Catalog{Level: ops.CatalogLevelDatabases, Items: items}, nil
}

func (driver) Tables(ctx context.Context, req ops.DBRequest, database, _ string) (*ops.Catalog, error) {
	db, err := open(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	query := fmt.Sprintf("SELECT table_name, COALESCE(table_rows,0) FROM information_schema.tables WHERE table_schema='%s' AND table_type='BASE TABLE' ORDER BY table_name", database)
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("列出表失败: %w", err)
	}
	defer rows.Close()
	items := []ops.CatalogItem{}
	for rows.Next() {
		var item ops.CatalogItem
		if err := rows.Scan(&item.Name, &item.Rows); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &ops.Catalog{Level: ops.CatalogLevelTables, Items: items, Note: "行数为服务端估算"}, nil
}

func (driver) Columns(ctx context.Context, req ops.DBRequest, database, _ string, table string) (*ops.Catalog, error) {
	db, err := open(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	query := fmt.Sprintf("SELECT column_name, column_type, is_nullable FROM information_schema.columns WHERE table_schema='%s' AND table_name='%s' ORDER BY ordinal_position", database, table)
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("列出列失败: %w", err)
	}
	defer rows.Close()
	items := []ops.CatalogItem{}
	for rows.Next() {
		var item ops.CatalogItem
		var nullable string
		if err := rows.Scan(&item.Name, &item.Type, &nullable); err != nil {
			return nil, err
		}
		item.Nullable = strings.EqualFold(nullable, "YES")
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &ops.Catalog{Level: ops.CatalogLevelColumns, Items: items, Note: "列定义来自 information_schema"}, nil
}

func (driver) Browse(ctx context.Context, req ops.DBRequest, target ops.BrowseTarget, limit, offset int) (*ops.BrowseResult, error) {
	db, err := open(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	query := fmt.Sprintf("SELECT * FROM `%s`.`%s` LIMIT %d OFFSET %d", target.Database, target.Name, limit+1, offset)
	result, err := ops.RunBoundedQuery(ctx, db, true, query, limit)
	if err != nil {
		return nil, err
	}
	result.Note = fmt.Sprintf("只读浏览，返回 %d 行", len(result.Rows))
	result.Note = ops.BrowseNote(result.Note, result, limit)
	return result, nil
}

func (driver) ReadOnlyQuery(ctx context.Context, req ops.DBRequest, text string) (*ops.BrowseResult, error) {
	stmt, err := classify(text)
	if err != nil {
		return nil, err
	}
	db, err := open(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	result, err := ops.RunBoundedQuery(ctx, db, true, stmt, ops.BrowseRowCap)
	if err != nil {
		return nil, err
	}
	result.Note = fmt.Sprintf("只读查询，最多返回 %d 行", ops.BrowseRowCap)
	result.Note = ops.BrowseNote(result.Note, result, ops.BrowseRowCap)
	return result, nil
}

// Execute runs one statement. classifyExec decides the path; a write is
// refused here unless the connection's allow-write switch is on.
func (driver) Execute(ctx context.Context, req ops.DBRequest, text string) (*ops.QueryResult, error) {
	readOnly, stmt, err := classifyExec(text)
	if err != nil {
		return nil, err
	}
	if readOnly {
		result, err := (driver{}).ReadOnlyQuery(ctx, req, stmt)
		if err != nil {
			return nil, err
		}
		return &ops.QueryResult{ReadOnly: true, Rows: result, Note: result.Note}, nil
	}
	if !req.Connection.AllowWrite() {
		return nil, fmt.Errorf("%w: 这条连接没有打开「允许写操作」", ops.ErrReadOnly)
	}
	db, err := open(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	result, err := db.ExecContext(ctx, stmt)
	if err != nil {
		return nil, mysqlQueryError(err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, &ops.QueryError{Failure: ops.QueryFailureFailed, Err: err}
	}
	return &ops.QueryResult{Affected: affected, Note: fmt.Sprintf("写操作完成，影响 %d 行", affected)}, nil
}

// classifyExec decides whether one statement is a read or a write. It reuses
// classify for reads; any other single statement (a leading write word, or a
// read containing INTO/locking/write constructs) is a write candidate. Empty
// and multi-statement input never reaches the database.
func classifyExec(text string) (readOnly bool, stmt string, err error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false, "", fmt.Errorf("%w: 查询不能为空", ops.ErrInvalid)
	}
	if !dbutil.SingleStatement(trimmed) {
		return false, "", fmt.Errorf("%w: 仅允许单条语句", ops.ErrInvalid)
	}
	if len(dbutil.Tokens(trimmed)) == 0 {
		return false, "", fmt.Errorf("%w: 查询不能为空", ops.ErrInvalid)
	}
	if stmt, err := classify(trimmed); err == nil {
		return true, stmt, nil
	}
	return false, trimmed, nil
}

func mysqlQueryError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &ops.QueryError{Failure: ops.QueryFailureTimeout, Err: err}
	}
	var mysqlErr *mysqldrv.MySQLError
	if errors.As(err, &mysqlErr) {
		switch mysqlErr.Number {
		case 1049:
			return &ops.QueryError{Failure: ops.QueryFailureDatabase, Err: err}
		case 1044, 1142:
			return &ops.QueryError{Failure: ops.QueryFailurePermission, Err: err}
		case 1064:
			return &ops.QueryError{Failure: ops.QueryFailureSyntax, Err: err}
		case 1205, 1213:
			return &ops.QueryError{Failure: ops.QueryFailureTimeout, Err: err}
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return &ops.QueryError{Failure: ops.QueryFailureNetwork, Err: err}
	}
	return &ops.QueryError{Failure: ops.QueryFailureFailed, Err: err}
}

var writeWords = map[string]bool{
	"insert": true, "update": true, "delete": true, "replace": true, "merge": true,
	"truncate": true, "alter": true, "drop": true, "create": true, "call": true,
	"grant": true, "revoke": true, "rename": true, "load": true, "handler": true,
	"lock": true, "unlock": true,
}

// classify accepts one read-only MySQL statement and returns it with a row
// limit for SELECT/WITH. Writes never reach the database: non-query leading
// words, multiple statements, INTO, and locking clauses are rejected here, and
// the query runs in a read-only transaction as a second barrier.
func classify(text string) (string, error) {
	stmt := strings.TrimSpace(text)
	if stmt == "" {
		return "", fmt.Errorf("%w: 查询不能为空", ops.ErrReadOnly)
	}
	if !dbutil.SingleStatement(stmt) {
		return "", fmt.Errorf("%w: 仅允许单条语句", ops.ErrReadOnly)
	}
	tokens := dbutil.Tokens(stmt)
	if len(tokens) == 0 {
		return "", fmt.Errorf("%w: 查询不能为空", ops.ErrReadOnly)
	}
	switch tokens[0] {
	case "select", "show", "describe", "desc", "explain", "with":
	default:
		return "", fmt.Errorf("%w: 仅允许 SELECT/SHOW/DESCRIBE/EXPLAIN/WITH", ops.ErrReadOnly)
	}
	if dbutil.ContainsWord(tokens, "into") {
		return "", fmt.Errorf("%w: 语句包含被禁止的子句 INTO", ops.ErrReadOnly)
	}
	for i, word := range tokens {
		if word == "for" && i+1 < len(tokens) {
			switch tokens[i+1] {
			case "update", "share", "no", "key":
				return "", fmt.Errorf("%w: 语句包含加锁子句", ops.ErrReadOnly)
			}
		}
	}
	if tokens[0] != "show" && tokens[0] != "describe" && tokens[0] != "desc" {
		for _, word := range tokens {
			if writeWords[word] {
				return "", fmt.Errorf("%w: 语句包含写操作 %s", ops.ErrReadOnly, word)
			}
		}
	}
	if (tokens[0] == "select" || tokens[0] == "with" || tokens[0] == "explain") && !dbutil.ContainsWord(tokens, "limit") {
		stmt += fmt.Sprintf(" LIMIT %d", ops.BrowseRowCap+1)
	}
	return stmt, nil
}
