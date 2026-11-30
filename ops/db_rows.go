package ops

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// RunBoundedQuery executes one query and returns at most limit rows. When
// readOnly is true it runs inside a read-only transaction, which blocks writes
// on MySQL and PostgreSQL even when a query smuggles one through a CTE; MSSQL
// passes false because it has no read-only transaction.
//
// The caller still owns statement classification: this helper caps the result
// and runs the transaction, it does not decide whether the statement is safe.
func RunBoundedQuery(ctx context.Context, db *sql.DB, readOnly bool, stmt string, limit int) (*BrowseResult, error) {
	if limit <= 0 {
		limit = DefaultBrowseLimit
	}
	if limit > BrowseRowCap {
		limit = BrowseRowCap
	}
	var rows *sql.Rows
	var err error
	if readOnly {
		tx, txErr := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if txErr != nil {
			return nil, fmt.Errorf("开启只读事务失败: %w", txErr)
		}
		defer tx.Rollback()
		rows, err = tx.QueryContext(ctx, stmt)
	} else {
		rows, err = db.QueryContext(ctx, stmt)
	}
	if err != nil {
		return nil, fmt.Errorf("查询失败: %w", err)
	}
	defer rows.Close()
	return readRows(rows, limit)
}

// ExecuteStatement runs one already-classified write. The caller's connection
// decides whether the write is allowed; this helper performs the statement and
// maps a driver error through classifyErr. A read never enters here.
func ExecuteStatement(ctx context.Context, db *sql.DB, stmt string, allowWrite bool, classifyErr func(error) error) (*QueryResult, error) {
	if !allowWrite {
		return nil, fmt.Errorf("%w: 这条连接没有打开「允许写操作」", ErrReadOnly)
	}
	result, err := db.ExecContext(ctx, stmt)
	if err != nil {
		return nil, classifyErr(err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, &QueryError{Failure: QueryFailureFailed, Err: err}
	}
	return &QueryResult{Affected: affected, Note: fmt.Sprintf("写操作完成，影响 %d 行", affected)}, nil
}

// BrowseNote appends the standard truncation notes to note.
func BrowseNote(note string, result *BrowseResult, limit int) string {
	if result.RowsTruncated {
		note = appendNote(note, fmt.Sprintf("结果超过 %d 行已截断", limit))
	}
	if result.CellsTruncated {
		note = appendNote(note, fmt.Sprintf("单元格超过 %d 字节已截断", BrowseCellCap))
	}
	return note
}

func readRows(rows *sql.Rows, limit int) (*BrowseResult, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := &BrowseResult{Columns: columns}
	for rows.Next() {
		if len(result.Rows) == limit {
			result.RowsTruncated = true
			break
		}
		raw := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make([]string, len(columns))
		for i, value := range raw {
			text, truncated := TruncateCell(cellText(value))
			row[i] = text
			if truncated {
				result.CellsTruncated = true
			}
		}
		result.Rows = append(result.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func cellText(value any) string {
	switch x := value.(type) {
	case nil:
		return ""
	case []byte:
		return string(x)
	case string:
		return x
	case time.Time:
		return x.Format("2006-01-02 15:04:05")
	default:
		return fmt.Sprintf("%v", x)
	}
}

// TruncateCell removes NUL bytes and cuts text to BrowseCellCap bytes on a
// rune boundary, appending "…" and reporting that it was cut.
func TruncateCell(text string) (string, bool) {
	text = strings.ReplaceAll(text, "\x00", "")
	if len(text) <= BrowseCellCap {
		return text, false
	}
	cut := BrowseCellCap
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "…", true
}
