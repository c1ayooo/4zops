package ops

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c1ayooo/4zops/ops/internal/dbutil"
)

const (
	// BrowseRowCap is the maximum number of rows one browse or query returns.
	BrowseRowCap = 200
	// BrowseCellCap is the maximum number of bytes kept from one cell.
	BrowseCellCap = 512
	// DefaultBrowseLimit is the page size used when the caller asks for none.
	DefaultBrowseLimit = 50

	dbOperationTimeout = 12 * time.Second
)

// CatalogLevel names the tree level a Catalog belongs to.
type CatalogLevel string

const (
	CatalogLevelDatabases CatalogLevel = "databases"
	CatalogLevelTables    CatalogLevel = "tables"
	CatalogLevelColumns   CatalogLevel = "columns"
)

// CatalogItem is one database, table or column. Rows is an estimate when the
// server provides one, zero when it does not. Type and Nullable describe a
// column; other levels leave them empty.
type CatalogItem struct {
	Name     string `json:"name"`
	Schema   string `json:"schema,omitempty"`
	Type     string `json:"type,omitempty"`
	Nullable bool   `json:"nullable,omitempty"`
	Rows     int64  `json:"rows,omitempty"`
}

// Catalog is one level of the tree. Note explains a type's limits (for
// example sampled MongoDB fields) instead of inventing a level it lacks.
type Catalog struct {
	Level CatalogLevel  `json:"level"`
	Items []CatalogItem `json:"items"`
	Note  string        `json:"note,omitempty"`
}

// BrowseResult is a paged read. Cells are already stringified and truncated to
// BrowseCellCap; RowsTruncated and CellsTruncated say so explicitly.
type BrowseResult struct {
	Columns        []string   `json:"columns"`
	Rows           [][]string `json:"rows"`
	Note           string     `json:"note,omitempty"`
	RowsTruncated  bool       `json:"rows_truncated,omitempty"`
	CellsTruncated bool       `json:"cells_truncated,omitempty"`
}

// BrowseTarget names what to browse. Database and Schema are optional where the
// kind has them; Name is a table, a MongoDB collection, or a Redis key pattern.
type BrowseTarget struct {
	Database string `json:"database,omitempty"`
	Schema   string `json:"schema,omitempty"`
	Name     string `json:"name,omitempty"`
}

// QueryResult is one executed statement. A read sets ReadOnly and Rows; a
// write sets Affected (zero is a real answer) and leaves Rows nil. The write
// only runs when the connection's allow-write switch is on.
type QueryResult struct {
	ReadOnly bool          `json:"read_only"`
	Affected int64         `json:"affected"`
	Rows     *BrowseResult `json:"rows,omitempty"`
	Note     string        `json:"note,omitempty"`
}

// DBRequest is one database operation's inputs: the validated connection, its
// credential, and the egress dialer (nil means the driver's direct default).
type DBRequest struct {
	Connection Connection
	Credential Credential
	Dialer     Dialer
}

// Validate checks that the request is for a database connection and that the
// credential matches its authentication method.
func (r DBRequest) Validate() error {
	kind := r.Connection.Kind()
	if !kind.Valid() {
		return invalidKind(kind)
	}
	if !kind.IsDatabase() {
		return fieldErr("kind", "数据库客户端只能操作数据库连接（得到 %q）", kind)
	}
	return r.Credential.Validate(kind, r.Connection.Auth())
}

// ResolveDatabase returns database when set, otherwise the connection's
// database. Both empty is an error: no layer invents a database name.
func (r DBRequest) ResolveDatabase(database string) (string, error) {
	if database == "" {
		database = r.Connection.Database()
	}
	if database == "" {
		return "", fieldErr("database", "需要指定数据库")
	}
	if err := ValidateDatabaseName(r.Connection.Kind(), database); err != nil {
		return "", err
	}
	return database, nil
}

// ConnectionTo returns the request's connection redirected to database. It
// reuses the connection when it already points there; the name goes through
// the same validation as a new connection.
func (r DBRequest) ConnectionTo(database string) (Connection, error) {
	if database == "" || database == r.Connection.Database() {
		return r.Connection, nil
	}
	return r.Connection.WithDatabase(database)
}

// DBDriver is the database half of a connection kind. Driver packages register
// one implementation per kind; the core package imports none, so a build that
// omits a driver simply cannot use that kind.
//
// The methods assume the request passed DBRequest.Validate and the catalog or
// browse arguments passed the dispatch functions' validation. Those functions
// (Databases/Tables/Columns/Browse/ReadOnlyQuery) are the intended entry
// points; call a driver directly only with the same validation.
type DBDriver interface {
	Kind() Kind
	Probe(ctx context.Context, req DBRequest) (string, error)
	Databases(ctx context.Context, req DBRequest) (*Catalog, error)
	Tables(ctx context.Context, req DBRequest, database, schema string) (*Catalog, error)
	Columns(ctx context.Context, req DBRequest, database, schema, table string) (*Catalog, error)
	Browse(ctx context.Context, req DBRequest, target BrowseTarget, limit, offset int) (*BrowseResult, error)
	ReadOnlyQuery(ctx context.Context, req DBRequest, text string) (*BrowseResult, error)
	// Execute runs one statement: reads go through the read-only path, writes
	// only when req.Connection.AllowWrite is true. The driver classifies the
	// statement; the caller cannot choose the path.
	Execute(ctx context.Context, req DBRequest, text string) (*QueryResult, error)
}

var (
	dbDriversMu sync.RWMutex
	dbDrivers   = map[Kind]DBDriver{}
)

// RegisterDBDriver installs a driver for its kind. Registration is explicit:
// a consumer imports the driver package and calls this once at assembly time.
// Registering twice, or for a non-database kind, panics.
func RegisterDBDriver(driver DBDriver) {
	if driver == nil {
		panic("ops: nil database driver")
	}
	kind := driver.Kind()
	if !kind.IsDatabase() {
		panic(fmt.Sprintf("ops: %q is not a database kind", kind))
	}
	dbDriversMu.Lock()
	defer dbDriversMu.Unlock()
	if _, exists := dbDrivers[kind]; exists {
		panic(fmt.Sprintf("ops: database driver for %s already registered", kind))
	}
	dbDrivers[kind] = driver
}

func dbDriverFor(kind Kind) (DBDriver, error) {
	dbDriversMu.RLock()
	driver := dbDrivers[kind]
	dbDriversMu.RUnlock()
	if driver == nil {
		return nil, fmt.Errorf("%w: %s（import and register ops/drivers/...）", ErrDriverMissing, kind)
	}
	return driver, nil
}

// DefaultPort returns the conventional port for a database kind, or 0 when the
// kind has none. Connections still carry an explicit port.
func DefaultPort(kind Kind) int {
	if !kind.IsDatabase() {
		return 0
	}
	rules, ok := rulesFor(kind)
	if !ok {
		return 0
	}
	return rules.defaultPort
}

var (
	mysqlIdentRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,63}$`)
	postgresIdentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,62}$`)
	mssqlIdentRE    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,127}$`)
	mongoDBRE       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	mongoCollRE     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	redisDBRE       = regexp.MustCompile(`^(?:db)?([0-9]{1,3})$`)
)

// ValidateDatabaseName checks one kind's database-name rule. An empty name
// means "not specified" and passes; callers that require one use
// DBRequest.ResolveDatabase.
func ValidateDatabaseName(kind Kind, name string) error {
	if !kind.Valid() {
		return invalidKind(kind)
	}
	if kind == KindSSH {
		if name != "" {
			return fieldErr("database", "SSH 连接没有数据库名")
		}
		return nil
	}
	if name == "" {
		return nil
	}
	switch kind {
	case KindMySQL:
		if !mysqlIdentRE.MatchString(name) {
			return fieldErr("database", "mysql 数据库名必须是字母、数字、下划线或 $，以字母或下划线开头，且不超过 64 个字符（得到 %q）", name)
		}
	case KindPostgres:
		if !postgresIdentRE.MatchString(name) {
			return fieldErr("database", "postgres 数据库名必须是字母、数字、下划线或 $，以字母或下划线开头，且不超过 63 个字符（得到 %q）", name)
		}
	case KindMSSQL:
		if !mssqlIdentRE.MatchString(name) {
			return fieldErr("database", "mssql 数据库名必须是字母、数字、下划线或 $，以字母或下划线开头，且不超过 128 个字符（得到 %q）", name)
		}
	case KindRedis:
		match := redisDBRE.FindStringSubmatch(name)
		if match == nil {
			return fieldErr("database", "redis 的数据库是 0..255 的数字编号（可写 db0 形式，得到 %q）", name)
		}
		if n, err := strconv.Atoi(match[1]); err != nil || n > 255 {
			return fieldErr("database", "redis 的数据库是 0..255 的数字编号（可写 db0 形式，得到 %q）", name)
		}
	case KindMongoDB:
		if !mongoDBRE.MatchString(name) {
			return fieldErr("database", "mongodb 数据库名必须是字母、数字、下划线或连字符，且不超过 64 个字符（得到 %q）", name)
		}
	}
	return nil
}

func identifierRE(kind Kind) *regexp.Regexp {
	switch kind {
	case KindMySQL:
		return mysqlIdentRE
	case KindPostgres:
		return postgresIdentRE
	case KindMSSQL:
		return mssqlIdentRE
	default:
		return nil
	}
}

func validateIdentifier(kind Kind, field, name string) error {
	re := identifierRE(kind)
	if re == nil {
		return fieldErr(field, "%s 没有标识符层级", kind)
	}
	if name == "" {
		return fieldErr(field, "不能为空")
	}
	if !re.MatchString(name) {
		return fieldErr(field, "%s 标识符 %q 非法：只允许字母、数字、下划线和 $，且以字母或下划线开头", kind, name)
	}
	return nil
}

func validateSchema(kind Kind, schema string) error {
	if schema == "" {
		return nil
	}
	if kind == KindMySQL {
		return fieldErr("schema", "MySQL 没有独立的 schema 层级")
	}
	return validateIdentifier(kind, "schema", schema)
}

func validateCollectionName(name string) error {
	if name == "" {
		return fieldErr("name", "集合名不能为空")
	}
	if !mongoCollRE.MatchString(name) {
		return fieldErr("name", "mongodb 集合名 %q 非法：只允许字母、数字、下划线、点和连字符，且以字母、数字或下划线开头", name)
	}
	return nil
}

func validateKeyPattern(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 200 {
		return fieldErr("name", "redis 键模式长度超过 200（得到 %d）", len(name))
	}
	if strings.ContainsAny(name, "\x00\r\n") {
		return fieldErr("name", "redis 键模式含控制字符")
	}
	return nil
}

// Validate checks that target can be browsed on kind. It rejects path-like or
// quoted identifiers before any driver sees them.
func (t BrowseTarget) Validate(kind Kind) error {
	if !kind.Valid() {
		return invalidKind(kind)
	}
	if !kind.IsDatabase() {
		return fieldErr("kind", "SSH 连接没有库表目录")
	}
	if t.Database != "" {
		if err := ValidateDatabaseName(kind, t.Database); err != nil {
			return err
		}
	}
	switch kind {
	case KindRedis:
		if t.Schema != "" {
			return fieldErr("schema", "Redis 没有 schema 层级")
		}
		return validateKeyPattern(t.Name)
	case KindMongoDB:
		if t.Schema != "" {
			return fieldErr("schema", "MongoDB 没有 schema 层级")
		}
		return validateCollectionName(t.Name)
	default:
		if err := validateSchema(kind, t.Schema); err != nil {
			return err
		}
		return validateIdentifier(kind, "name", t.Name)
	}
}

// ClampBrowse normalizes one page request: a negative offset becomes zero, a
// non-positive limit becomes DefaultBrowseLimit, and a limit above
// BrowseRowCap becomes BrowseRowCap (clamped reports that).
func ClampBrowse(limit, offset int) (int, int, bool) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		return DefaultBrowseLimit, offset, false
	}
	if limit > BrowseRowCap {
		return BrowseRowCap, offset, true
	}
	return limit, offset, false
}

func dbContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, dbOperationTimeout)
}

func appendNote(note, extra string) string {
	if note == "" {
		return extra
	}
	return note + "；" + extra
}

// ProbeDatabase asks one database for its server version. It is the node
// executor's first request/response operation; failures carry a ProbeFailure
// so the receipt can name the reason.
func ProbeDatabase(ctx context.Context, req DBRequest) (string, error) {
	if err := req.Validate(); err != nil {
		return "", err
	}
	driver, err := dbDriverFor(req.Connection.Kind())
	if err != nil {
		return "", err
	}
	ctx, cancel := dbContext(ctx)
	defer cancel()
	return driver.Probe(ctx, req)
}

// Databases lists the databases visible to the connection. Redis reports its
// non-empty logical databases; other kinds list their catalogs.
func Databases(ctx context.Context, req DBRequest) (*Catalog, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	driver, err := dbDriverFor(req.Connection.Kind())
	if err != nil {
		return nil, err
	}
	ctx, cancel := dbContext(ctx)
	defer cancel()
	return driver.Databases(ctx, req)
}

// Tables lists tables (SQL) or collections (MongoDB). Redis has no such level.
func Tables(ctx context.Context, req DBRequest, database, schema string) (*Catalog, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	kind := req.Connection.Kind()
	if kind == KindRedis {
		return nil, fmt.Errorf("%w: Redis 没有表层级，请按键浏览", ErrUnsupported)
	}
	resolved, err := req.ResolveDatabase(database)
	if err != nil {
		return nil, err
	}
	if kind == KindMongoDB {
		if schema != "" {
			return nil, fieldErr("schema", "MongoDB 没有 schema 层级")
		}
	} else if err := validateSchema(kind, schema); err != nil {
		return nil, err
	}
	driver, err := dbDriverFor(kind)
	if err != nil {
		return nil, err
	}
	ctx, cancel := dbContext(ctx)
	defer cancel()
	return driver.Tables(ctx, req, resolved, schema)
}

// Columns lists columns of one table, or fields sampled from a MongoDB
// collection. Redis has no such level.
func Columns(ctx context.Context, req DBRequest, database, schema, table string) (*Catalog, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	kind := req.Connection.Kind()
	if kind == KindRedis {
		return nil, fmt.Errorf("%w: Redis 没有列层级，请按键浏览", ErrUnsupported)
	}
	resolved, err := req.ResolveDatabase(database)
	if err != nil {
		return nil, err
	}
	if kind == KindMongoDB {
		if schema != "" {
			return nil, fieldErr("schema", "MongoDB 没有 schema 层级")
		}
		if err := validateCollectionName(table); err != nil {
			return nil, err
		}
	} else {
		if err := validateSchema(kind, schema); err != nil {
			return nil, err
		}
		if err := validateIdentifier(kind, "table", table); err != nil {
			return nil, err
		}
	}
	driver, err := dbDriverFor(kind)
	if err != nil {
		return nil, err
	}
	ctx, cancel := dbContext(ctx)
	defer cancel()
	return driver.Columns(ctx, req, resolved, schema, table)
}

// Browse reads one page of a table, collection or Redis key pattern.
func Browse(ctx context.Context, req DBRequest, target BrowseTarget, limit, offset int) (*BrowseResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := target.Validate(req.Connection.Kind()); err != nil {
		return nil, err
	}
	if req.Connection.Kind() != KindRedis {
		resolved, err := req.ResolveDatabase(target.Database)
		if err != nil {
			return nil, err
		}
		target.Database = resolved
	}
	limit, offset, clamped := ClampBrowse(limit, offset)
	driver, err := dbDriverFor(req.Connection.Kind())
	if err != nil {
		return nil, err
	}
	ctx, cancel := dbContext(ctx)
	defer cancel()
	result, err := driver.Browse(ctx, req, target, limit, offset)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("ops: 数据库驱动返回了空结果")
	}
	if clamped {
		result.Note = appendNote(result.Note, fmt.Sprintf("请求的条数超过上限，已按 %d 行返回", BrowseRowCap))
	}
	return result, nil
}

// ReadOnlyQuery runs one read-only SQL statement. The driver classifies the
// statement for its dialect; writes never run through this path.
func ReadOnlyQuery(ctx context.Context, req DBRequest, text string) (*BrowseResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	kind := req.Connection.Kind()
	if kind == KindRedis || kind == KindMongoDB {
		return nil, fmt.Errorf("%w: %s 不支持 SQL 查询，请浏览键或集合", ErrUnsupported, kind)
	}
	driver, err := dbDriverFor(kind)
	if err != nil {
		return nil, err
	}
	ctx, cancel := dbContext(ctx)
	defer cancel()
	result, err := driver.ReadOnlyQuery(ctx, req, text)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("ops: 数据库驱动返回了空结果")
	}
	return result, nil
}

// ClassifyStatement separates one accepted read from a write candidate. read is
// the dialect's read-only classifier; when it accepts the text the statement is
// a read with that classifier's rewritten form (for example, a row limit).
// Anything else that is one statement is a write candidate; empty and
// multi-statement input never reaches a database.
func ClassifyStatement(text string, read func(string) (string, error)) (readOnly bool, stmt string, err error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false, "", fmt.Errorf("%w: 查询不能为空", ErrInvalid)
	}
	if !dbutil.SingleStatement(trimmed) {
		return false, "", fmt.Errorf("%w: 仅允许单条语句", ErrInvalid)
	}
	if len(dbutil.Tokens(trimmed)) == 0 {
		return false, "", fmt.Errorf("%w: 查询不能为空", ErrInvalid)
	}
	if rewritten, err := read(trimmed); err == nil {
		return true, rewritten, nil
	}
	return false, trimmed, nil
}

// ExecuteQuery runs one statement through the driver's classifier. A read runs
// read-only; a write runs only when the connection's allow-write switch is on,
// otherwise the driver returns ErrReadOnly. There is no caller-side switch that
// can turn a write into a read.
func ExecuteQuery(ctx context.Context, req DBRequest, text string) (*QueryResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	kind := req.Connection.Kind()
	if kind == KindRedis || kind == KindMongoDB {
		return nil, fmt.Errorf("%w: %s 不支持 SQL 查询，请浏览键或集合", ErrUnsupported, kind)
	}
	driver, err := dbDriverFor(kind)
	if err != nil {
		return nil, err
	}
	ctx, cancel := dbContext(ctx)
	defer cancel()
	result, err := driver.Execute(ctx, req, text)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("ops: 数据库驱动返回了空结果")
	}
	return result, nil
}
