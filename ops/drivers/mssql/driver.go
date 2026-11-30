// Package mssql registers the SQL Server driver. A consumer imports this
// package and calls ops.RegisterDBDriver(mssql.Driver()) once at assembly time.
//
// Adapted from the 4zreco project's dbclient SQL Server path (snapshot of
// 2026-09-15, Apache-2.0), same author; this repository is released with
// 4zrcin under AGPL-3.0.
package mssql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/c1ayooo/4zops/ops"
	"github.com/c1ayooo/4zops/ops/internal/dbutil"
	mssqldrv "github.com/denisenkom/go-mssqldb"
	"github.com/denisenkom/go-mssqldb/msdsn"
)

type driver struct{}

// Driver returns the SQL Server database driver for ops.RegisterDBDriver.
func Driver() ops.DBDriver { return driver{} }

func (driver) Kind() ops.Kind { return ops.KindMSSQL }

func configFor(c ops.Connection, cred ops.Credential) msdsn.Config {
	return msdsn.Config{
		Host:        c.Host(),
		Port:        uint64(c.Port()),
		User:        c.Username(),
		Password:    cred.Password,
		Database:    c.Database(),
		DialTimeout: 8 * time.Second,
		Encryption:  msdsn.EncryptionDisabled,
	}
}

func open(c ops.Connection, cred ops.Credential, dialer ops.Dialer) (*sql.DB, error) {
	connector := mssqldrv.NewConnectorConfig(configFor(c, cred))
	if dialer != nil {
		connector.Dialer = guardedDialer{inner: dialer}
	}
	return sql.OpenDB(connector), nil
}

// guardedDialer keeps go-mssqldb's nil-connection bug from panicking: the
// driver wraps whatever the dialer returns and writes to it before checking the
// error. On a dial failure we return a non-nil connection whose every operation
// reports the original error, so a proxy outage surfaces as an error instead of
// a crash. HostName marks DNS as resolved by the injected dialer's side.
type guardedDialer struct {
	inner ops.Dialer
}

func (d guardedDialer) HostName() string { return "" }

func (d guardedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.inner.DialContext(ctx, network, addr)
	if err == nil {
		return conn, nil
	}
	if conn != nil {
		conn.Close()
	}
	return failedConn{err: err}, err
}

type failedConn struct{ err error }

func (c failedConn) Read([]byte) (int, error)         { return 0, c.err }
func (c failedConn) Write([]byte) (int, error)        { return 0, c.err }
func (c failedConn) Close() error                     { return nil }
func (c failedConn) LocalAddr() net.Addr              { return failedAddr{} }
func (c failedConn) RemoteAddr() net.Addr             { return failedAddr{} }
func (c failedConn) SetDeadline(time.Time) error      { return nil }
func (c failedConn) SetReadDeadline(time.Time) error  { return nil }
func (c failedConn) SetWriteDeadline(time.Time) error { return nil }

type failedAddr struct{}

func (failedAddr) Network() string { return "tcp" }
func (failedAddr) String() string  { return "" }

func withHandle(ctx context.Context, req ops.DBRequest, database string, run func(*sql.DB) error) error {
	conn, err := req.ConnectionTo(database)
	if err != nil {
		return err
	}
	db, err := open(conn, req.Credential, req.Dialer)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := run(db); err != nil {
		return err
	}
	return nil
}

func (driver) Probe(ctx context.Context, req ops.DBRequest) (string, error) {
	db, err := open(req.Connection, req.Credential, req.Dialer)
	if err != nil {
		return "", &ops.ProbeError{Failure: ops.ProbeFailureFailed, Err: err}
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var version string
	if err := db.QueryRowContext(ctx, "SELECT @@VERSION").Scan(&version); err != nil {
		return "", mssqlProbeError(err)
	}
	if line, _, ok := strings.Cut(version, "\n"); ok {
		version = line
	}
	return strings.TrimSpace(version), nil
}

func mssqlProbeError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &ops.ProbeError{Failure: ops.ProbeFailureTimeout, Err: err}
	}
	var numbered interface{ SQLErrorNumber() int32 }
	if errors.As(err, &numbered) {
		switch numbered.SQLErrorNumber() {
		case 18452, 18456:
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
	var items []ops.CatalogItem
	err := withHandle(ctx, req, "", func(db *sql.DB) error {
		rows, err := db.QueryContext(ctx, "SELECT name FROM sys.databases WHERE state = 0 ORDER BY name")
		if err != nil {
			return fmt.Errorf("列出数据库失败: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			items = append(items, ops.CatalogItem{Name: name})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return &ops.Catalog{Level: ops.CatalogLevelDatabases, Items: items}, nil
}

func tableQuery(schema string) string {
	query := "SELECT SCHEMA_NAME(schema_id), name FROM sys.tables"
	if schema != "" {
		query += fmt.Sprintf(" WHERE SCHEMA_NAME(schema_id)='%s'", schema)
	}
	return query + " ORDER BY SCHEMA_NAME(schema_id), name"
}

func (driver) Tables(ctx context.Context, req ops.DBRequest, database, schema string) (*ops.Catalog, error) {
	var items []ops.CatalogItem
	err := withHandle(ctx, req, database, func(db *sql.DB) error {
		rows, err := db.QueryContext(ctx, tableQuery(schema))
		if err != nil {
			return fmt.Errorf("列出表失败: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item ops.CatalogItem
			if err := rows.Scan(&item.Schema, &item.Name); err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return &ops.Catalog{Level: ops.CatalogLevelTables, Items: items}, nil
}

func columnQuery(schema, table string) string {
	if schema == "" {
		return fmt.Sprintf("SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema = SCHEMA_NAME() AND table_name='%s' ORDER BY ordinal_position", table)
	}
	return fmt.Sprintf("SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema='%s' AND table_name='%s' ORDER BY ordinal_position", schema, table)
}

func (driver) Columns(ctx context.Context, req ops.DBRequest, database, schema, table string) (*ops.Catalog, error) {
	var items []ops.CatalogItem
	err := withHandle(ctx, req, database, func(db *sql.DB) error {
		rows, err := db.QueryContext(ctx, columnQuery(schema, table))
		if err != nil {
			return fmt.Errorf("列出列失败: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item ops.CatalogItem
			var nullable string
			if err := rows.Scan(&item.Name, &item.Type, &nullable); err != nil {
				return err
			}
			item.Nullable = strings.EqualFold(nullable, "YES")
			items = append(items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return &ops.Catalog{Level: ops.CatalogLevelColumns, Items: items, Note: "列定义来自 information_schema"}, nil
}

func browseQuery(schema, table string, limit, offset int) string {
	name := "[" + table + "]"
	if schema != "" {
		name = "[" + schema + "].[" + table + "]"
	}
	return fmt.Sprintf("SELECT * FROM %s ORDER BY (SELECT NULL) OFFSET %d ROWS FETCH NEXT %d ROWS ONLY", name, offset, limit+1)
}

func (driver) Browse(ctx context.Context, req ops.DBRequest, target ops.BrowseTarget, limit, offset int) (*ops.BrowseResult, error) {
	var result *ops.BrowseResult
	err := withHandle(ctx, req, target.Database, func(db *sql.DB) error {
		got, err := ops.RunBoundedQuery(ctx, db, false, browseQuery(target.Schema, target.Name, limit, offset), limit)
		if err != nil {
			return err
		}
		result = got
		return nil
	})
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
	result, err := ops.RunBoundedQuery(ctx, db, false, stmt, ops.BrowseRowCap)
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
		return nil, mssqlQueryError(err)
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

func mssqlQueryError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &ops.QueryError{Failure: ops.QueryFailureTimeout, Err: err}
	}
	var sqlErr mssqldrv.Error
	if errors.As(err, &sqlErr) {
		switch sqlErr.Number {
		case 4060:
			return &ops.QueryError{Failure: ops.QueryFailureDatabase, Err: err}
		case 229, 230:
			return &ops.QueryError{Failure: ops.QueryFailurePermission, Err: err}
		case 102:
			return &ops.QueryError{Failure: ops.QueryFailureSyntax, Err: err}
		case 1205, 1222:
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
	"insert": true, "update": true, "delete": true, "merge": true, "truncate": true,
	"alter": true, "drop": true, "create": true, "exec": true, "execute": true,
	"backup": true, "restore": true, "dbcc": true, "shutdown": true, "kill": true,
	"grant": true, "revoke": true, "deny": true, "into": true, "bulk": true,
	"updlock": true, "holdlock": true, "xlock": true, "tablockx": true,
}

// classify accepts one read-only SQL Server statement. SQL Server has no
// read-only transaction, so the classifier is the barrier: only SELECT/WITH is
// allowed, and write keywords, SELECT INTO and locking hints are rejected
// wherever they appear outside literals and comments. A database login with
// read-only permissions remains the final boundary for side-effect functions.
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
	case "select", "with":
	default:
		return "", fmt.Errorf("%w: 仅允许 SELECT/WITH", ops.ErrReadOnly)
	}
	for _, word := range tokens {
		if writeWords[word] {
			return "", fmt.Errorf("%w: 语句包含写操作或锁提示 %s", ops.ErrReadOnly, word)
		}
	}
	if dbutil.ContainsPhrase(tokens, "next", "value") {
		return "", fmt.Errorf("%w: 语句包含序列推进 NEXT VALUE", ops.ErrReadOnly)
	}
	for i, word := range tokens {
		if word == "for" && i+1 < len(tokens) && tokens[i+1] == "update" {
			return "", fmt.Errorf("%w: 语句包含加锁子句", ops.ErrReadOnly)
		}
	}
	return stmt, nil
}
