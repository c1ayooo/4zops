package ops

import (
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Kind is the closed set of connection kinds. A connection has exactly one
// kind and one host; there is no connection that is both SSH and a database.
type Kind string

const (
	KindSSH      Kind = "ssh"
	KindMySQL    Kind = "mysql"
	KindPostgres Kind = "postgres"
	KindMSSQL    Kind = "mssql"
	KindRedis    Kind = "redis"
	KindMongoDB  Kind = "mongodb"
)

// kindRules lists what each kind permits. kindDefs is the single list of
// supported kinds, so a new kind is one entry here rather than conditionals
// scattered across the validators.
type kindRules struct {
	keyAuth          bool // private-key authentication is allowed
	passwordOptional bool // an empty password is allowed (anonymous service)
	usernameOptional bool
	database         bool // a database name is allowed
	fingerprint      bool // a host fingerprint is allowed
	allowWrite       bool // the allow-write switch is allowed
	tls              bool // the TLS option is allowed
	defaultPort      int  // conventional port; 0 when the kind has none
}

var kindDefs = [...]struct {
	kind  Kind
	rules kindRules
}{
	{KindSSH, kindRules{keyAuth: true, fingerprint: true}},
	{KindMySQL, kindRules{database: true, allowWrite: true, defaultPort: 3306}},
	{KindPostgres, kindRules{database: true, allowWrite: true, defaultPort: 5432}},
	{KindMSSQL, kindRules{database: true, allowWrite: true, defaultPort: 1433}},
	{KindRedis, kindRules{passwordOptional: true, usernameOptional: true, database: true, allowWrite: true, defaultPort: 6379}},
	{KindMongoDB, kindRules{passwordOptional: true, usernameOptional: true, database: true, allowWrite: true, tls: true, defaultPort: 27017}},
}

// Valid reports whether k is one of the supported kinds.
func (k Kind) Valid() bool {
	_, ok := rulesFor(k)
	return ok
}

// IsDatabase reports whether k is a database kind (every kind except SSH).
func (k Kind) IsDatabase() bool { return k.Valid() && k != KindSSH }

func rulesFor(k Kind) (kindRules, bool) {
	for _, def := range kindDefs {
		if def.kind == k {
			return def.rules, true
		}
	}
	return kindRules{}, false
}

func supportedKinds() string {
	names := make([]string, len(kindDefs))
	for i, def := range kindDefs {
		names[i] = string(def.kind)
	}
	return strings.Join(names, "、")
}

func invalidKind(k Kind) error {
	return fieldErr("kind", "必须是 %s 之一（得到 %q）", supportedKinds(), k)
}

// Auth is the closed set of authentication methods. SSH accepts both; database
// kinds accept password only.
type Auth string

const (
	AuthPassword Auth = "password"
	AuthKey      Auth = "key"
)

// Valid reports whether a is one of the supported authentication methods.
func (a Auth) Valid() bool { return a == AuthPassword || a == AuthKey }

// TLSMode is the closed set of transport security choices for a kind that
// dials TLS. Off is the default and means a direct, unencrypted connection;
// verify uses the system roots to check the server certificate; skip-verify
// encrypts but accepts any certificate, for self-signed lab targets only.
type TLSMode string

const (
	TLSOff        TLSMode = "off"
	TLSVerify     TLSMode = "verify"
	TLSSkipVerify TLSMode = "skip-verify"
)

// Valid reports whether m is one of the supported TLS modes.
func (m TLSMode) Valid() bool { return m == TLSOff || m == TLSVerify || m == TLSSkipVerify }

func supportedTLSModes() string {
	return string(TLSOff) + "、" + string(TLSVerify) + "、" + string(TLSSkipVerify)
}

// SourceKind names where a connection came from.
type SourceKind string

const (
	SourceFact   SourceKind = "fact"
	SourceManual SourceKind = "manual"
)

// Source is where a connection came from: a ledger fact declared by the model,
// or an operator's manual entry.
type Source struct {
	Kind     SourceKind `json:"kind"`
	FactID   string     `json:"fact_id,omitempty"`
	Operator string     `json:"operator,omitempty"`
}

// ConnectionSpec is the input shape of a connection. Every entry path — model
// declarations, operator forms and command-channel operations — builds one and
// passes it to NewConnection; that call is the only way to obtain a
// Connection.
type ConnectionSpec struct {
	Kind        Kind   `json:"kind"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username,omitempty"`
	Auth        Auth   `json:"auth"`
	Database    string `json:"database,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Source      Source `json:"source"`
	AllowWrite  bool   `json:"allow_write,omitempty"`
	// TLS is the transport choice. An absent value means off (direct), so a
	// ledger row written before this option existed still loads.
	TLS      TLSMode `json:"tls,omitempty"`
	Revision int64   `json:"revision"`
}

// Connection is one validated connection: exactly one kind, one host and one
// authentication method. Fields are unexported so an invalid combination
// cannot be built by assignment; NewConnection and JSON decoding (which runs
// the same validation) are the only constructors. The credential is a separate
// block and never part of a Connection.
type Connection struct {
	kind        Kind
	host        string
	port        int
	username    string
	auth        Auth
	database    string
	fingerprint string
	source      Source
	allowWrite  bool
	tls         TLSMode
	revision    int64
}

// NewConnection validates spec and returns the connection it describes.
// Surrounding whitespace is trimmed from text fields; nothing else is
// rewritten, so an invalid value is reported instead of silently fixed.
func NewConnection(spec ConnectionSpec) (Connection, error) {
	spec.Kind = Kind(strings.TrimSpace(string(spec.Kind)))
	spec.Host = strings.TrimSpace(spec.Host)
	spec.Username = strings.TrimSpace(spec.Username)
	spec.Auth = Auth(strings.TrimSpace(string(spec.Auth)))
	spec.Database = strings.TrimSpace(spec.Database)
	spec.Fingerprint = strings.TrimSpace(spec.Fingerprint)
	spec.Source.Kind = SourceKind(strings.TrimSpace(string(spec.Source.Kind)))
	spec.Source.FactID = strings.TrimSpace(spec.Source.FactID)
	spec.Source.Operator = strings.TrimSpace(spec.Source.Operator)
	spec.TLS = TLSMode(strings.TrimSpace(string(spec.TLS)))
	if spec.TLS == "" {
		spec.TLS = TLSOff
	}
	if err := validateConnection(spec); err != nil {
		return Connection{}, err
	}
	return Connection{
		kind:        spec.Kind,
		host:        spec.Host,
		port:        spec.Port,
		username:    spec.Username,
		auth:        spec.Auth,
		database:    spec.Database,
		fingerprint: spec.Fingerprint,
		source:      spec.Source,
		allowWrite:  spec.AllowWrite,
		tls:         spec.TLS,
		revision:    spec.Revision,
	}, nil
}

func (c Connection) Kind() Kind   { return c.kind }
func (c Connection) Host() string { return c.host }
func (c Connection) Port() int    { return c.port }

// DialPort returns the port used to dial: the explicit port, or the kind's
// default when the connection left it zero. SSH has no default.
func (c Connection) DialPort() int {
	if c.port != 0 {
		return c.port
	}
	return DefaultPort(c.kind)
}

func (c Connection) Username() string    { return c.username }
func (c Connection) Auth() Auth          { return c.auth }
func (c Connection) Database() string    { return c.database }
func (c Connection) Fingerprint() string { return c.fingerprint }
func (c Connection) Source() Source      { return c.source }
func (c Connection) AllowWrite() bool    { return c.allowWrite }
func (c Connection) TLS() TLSMode        { return c.tls }
func (c Connection) Revision() int64     { return c.revision }
func (c Connection) Address() string     { return net.JoinHostPort(c.host, strconv.Itoa(c.DialPort())) }

// Spec returns the connection as an editable value; pass the result to
// NewConnection again after changing it.
func (c Connection) Spec() ConnectionSpec {
	return ConnectionSpec{
		Kind:        c.kind,
		Host:        c.host,
		Port:        c.port,
		Username:    c.username,
		Auth:        c.auth,
		Database:    c.database,
		Fingerprint: c.fingerprint,
		Source:      c.source,
		AllowWrite:  c.allowWrite,
		TLS:         c.tls,
		Revision:    c.revision,
	}
}

// WithDatabase returns a copy of c with its database set. The name goes
// through the same per-kind validation as a new connection.
func (c Connection) WithDatabase(database string) (Connection, error) {
	spec := c.Spec()
	spec.Database = database
	return NewConnection(spec)
}

// MarshalJSON encodes the validated spec. There is no credential in a
// Connection, so nothing secret can ride along.
func (c Connection) MarshalJSON() ([]byte, error) { return json.Marshal(c.Spec()) }

// UnmarshalJSON validates before accepting a stored connection, so a ledger
// file that holds an illegal combination fails to load instead of becoming a
// live connection.
func (c *Connection) UnmarshalJSON(data []byte) error {
	var spec ConnectionSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return err
	}
	decoded, err := NewConnection(spec)
	if err != nil {
		return err
	}
	*c = decoded
	return nil
}

const (
	maxHost       = 253
	maxUsername   = 128
	maxSourceText = 200
)

var fingerprintRE = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// ValidFingerprint reports whether value has the OpenSSH SHA256 fingerprint
// shape ("SHA256:" followed by 43 base64 characters).
func ValidFingerprint(value string) bool { return fingerprintRE.MatchString(value) }

func validateConnection(spec ConnectionSpec) error {
	rules, ok := rulesFor(spec.Kind)
	if !ok {
		return invalidKind(spec.Kind)
	}
	if err := validateHost(spec.Host); err != nil {
		return err
	}
	if spec.Port < 0 || spec.Port > 65535 {
		return fieldErr("port", "必须在 0..65535 之间（得到 %d）", spec.Port)
	}
	if spec.Port == 0 && !spec.Kind.IsDatabase() {
		return fieldErr("port", "SSH 连接必须显式指定 1..65535 的端口")
	}
	if err := validateAuth(spec.Kind, spec.Auth, rules); err != nil {
		return err
	}
	if err := validateUsername(rules, spec.Username); err != nil {
		return err
	}
	if err := validateDatabase(spec.Kind, rules, spec.Database); err != nil {
		return err
	}
	if err := validateFingerprint(spec.Kind, rules, spec.Fingerprint); err != nil {
		return err
	}
	if spec.AllowWrite && !rules.allowWrite {
		return fieldErr("allow_write", "%s 连接没有写操作开关", spec.Kind)
	}
	if err := validateTLS(spec.Kind, rules, spec.TLS); err != nil {
		return err
	}
	if err := validateSource(spec.Source); err != nil {
		return err
	}
	if spec.Revision < 0 {
		return fieldErr("revision", "不能为负（得到 %d）", spec.Revision)
	}
	return nil
}

// validateAuth checks the closed authentication set and its pairing with the
// kind. Connection validation and credential validation both call it, so the
// rule and its wording exist once.
func validateAuth(kind Kind, auth Auth, rules kindRules) error {
	if !auth.Valid() {
		return fieldErr("auth", "必须是 password 或 key（得到 %q）", auth)
	}
	if auth == AuthKey && !rules.keyAuth {
		return fieldErr("auth", "只有 SSH 连接支持私钥认证（%s 使用 %q）", kind, auth)
	}
	return nil
}

func validateHost(host string) error {
	if host == "" {
		return fieldErr("host", "不能为空")
	}
	if len(host) > maxHost {
		return fieldErr("host", "长度超过 %d（得到 %d）", maxHost, len(host))
	}
	if strings.ContainsFunc(host, unicode.IsControl) {
		return fieldErr("host", "包含控制字符")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return fieldErr("host", "不能是未指定、组播或链路本地地址（%q）", host)
		}
		return nil
	}
	return validateHostname(host)
}

// validateHostname accepts DNS host names and rejects everything else,
// including host:port pairs and bracketed IPv6 literals.
func validateHostname(host string) error {
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return fieldErr("host", "主机名 %q 含空标签", host)
		}
		if len(label) > 63 {
			return fieldErr("host", "主机名 %q 的单个标签超过 63 个字符", host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fieldErr("host", "主机名 %q 的标签不能以连字符开头或结尾", host)
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			alnum := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9'
			if !alnum && ch != '-' {
				return fieldErr("host", "主机名 %q 含非法字符 %q", host, ch)
			}
		}
	}
	return nil
}

func validateUsername(rules kindRules, username string) error {
	if len(username) > maxUsername {
		return fieldErr("username", "长度超过 %d（得到 %d）", maxUsername, len(username))
	}
	if strings.ContainsFunc(username, unicode.IsControl) {
		return fieldErr("username", "包含控制字符")
	}
	if username == "" && !rules.usernameOptional {
		return fieldErr("username", "不能为空")
	}
	return nil
}

func validateDatabase(kind Kind, rules kindRules, database string) error {
	if !rules.database {
		if database != "" {
			return fieldErr("database", "%s 连接没有数据库名", kind)
		}
		return nil
	}
	if database == "" {
		return nil
	}
	return ValidateDatabaseName(kind, database)
}

func validateFingerprint(kind Kind, rules kindRules, fingerprint string) error {
	if !rules.fingerprint {
		if fingerprint != "" {
			return fieldErr("fingerprint", "%s 连接没有主机指纹", kind)
		}
		return nil
	}
	if fingerprint != "" && !ValidFingerprint(fingerprint) {
		return fieldErr("fingerprint", "必须是 SHA256: 加 43 位 base64（得到 %q）", fingerprint)
	}
	return nil
}

// validateTLS checks the closed mode set and its pairing with the kind. Only
// MongoDB's driver dials TLS, so every other kind must stay at off rather than
// carry a choice that would be silently ignored.
func validateTLS(kind Kind, rules kindRules, mode TLSMode) error {
	if !mode.Valid() {
		return fieldErr("tls", "必须是 %s 之一（得到 %q）", supportedTLSModes(), mode)
	}
	if mode != TLSOff && !rules.tls {
		return fieldErr("tls", "%s 连接没有 TLS 选项（得到 %q）", kind, mode)
	}
	return nil
}

func validateSource(source Source) error {
	switch source.Kind {
	case SourceFact:
		if source.FactID == "" {
			return fieldErr("source.fact_id", "来源是事实时不能为空")
		}
		if err := validateSourceText("source.fact_id", source.FactID); err != nil {
			return err
		}
		if source.Operator != "" {
			return fieldErr("source.operator", "来源是事实时不接受操作员")
		}
	case SourceManual:
		if source.Operator == "" {
			return fieldErr("source.operator", "来源是手工填写时不能为空")
		}
		if err := validateSourceText("source.operator", source.Operator); err != nil {
			return err
		}
		if source.FactID != "" {
			return fieldErr("source.fact_id", "来源是手工填写时不接受事实编号")
		}
	default:
		return fieldErr("source.kind", "必须是 fact 或 manual（得到 %q）", source.Kind)
	}
	return nil
}

func validateSourceText(field, value string) error {
	if len(value) > maxSourceText {
		return fieldErr(field, "长度超过 %d（得到 %d）", maxSourceText, len(value))
	}
	if strings.ContainsFunc(value, unicode.IsControl) {
		return fieldErr(field, "包含控制字符")
	}
	return nil
}
