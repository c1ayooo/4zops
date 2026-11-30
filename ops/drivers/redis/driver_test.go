package redis

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/c1ayooo/4zops/ops"
)

type recordingDialer struct {
	addr string
	err  error
}

func (d *recordingDialer) DialContext(_ context.Context, _ string, addr string) (net.Conn, error) {
	d.addr = addr
	return nil, d.err
}

func testConnection(t *testing.T) ops.Connection {
	t.Helper()
	c, err := ops.NewConnection(ops.ConnectionSpec{
		Kind: ops.KindRedis, Host: "db.example.test", Port: 6379, Auth: ops.AuthPassword,
		Database: "0", Source: ops.Source{Kind: ops.SourceManual, Operator: "fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParseKeyspace(t *testing.T) {
	info := "# Keyspace\r\ndb0:keys=3,expires=1,avg_ttl=0\r\ndb2:keys=7,expires=0\r\nbroken\r\ndbX:keys=1\r\n"
	want := []ops.CatalogItem{{Name: "db0", Rows: 3}, {Name: "db2", Rows: 7}}
	if got := parseKeyspace(info); !reflect.DeepEqual(got, want) {
		t.Fatalf("parseKeyspace = %+v, want %+v", got, want)
	}
	if got := parseKeyspace("# Keyspace\r\n"); len(got) != 0 {
		t.Fatalf("空键空间解析出了条目: %+v", got)
	}
}

func TestResolveDB(t *testing.T) {
	c := testConnection(t)
	for _, tc := range []struct {
		target string
		want   int
	}{{"", 0}, {"3", 3}, {"db3", 3}, {"255", 255}} {
		got, err := resolveDB(c, tc.target)
		if err != nil || got != tc.want {
			t.Fatalf("resolveDB(%q) = %d, %v; want %d", tc.target, got, err, tc.want)
		}
	}
	for _, target := range []string{"abc", "-1", "256"} {
		if _, err := resolveDB(c, target); !errors.Is(err, ops.ErrInvalid) {
			t.Fatalf("resolveDB(%q) 没有拒绝: %v", target, err)
		}
	}
	empty := testConnection(t)
	spec := empty.Spec()
	spec.Database = ""
	empty, err := ops.NewConnection(spec)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := resolveDB(empty, ""); err != nil || got != 0 {
		t.Fatalf("空库号没有回落到 0: %d %v", got, err)
	}
}

func TestTTLText(t *testing.T) {
	for _, tc := range []struct {
		ttl  time.Duration
		want string
	}{{-2, "已过期"}, {-1, "永不过期"}, {5 * time.Second, "5s"}} {
		if got := ttlText(tc.ttl); got != tc.want {
			t.Fatalf("ttlText(%v) = %q, want %q", tc.ttl, got, tc.want)
		}
	}
}

func TestUnsupportedLevels(t *testing.T) {
	c := testConnection(t)
	req := ops.DBRequest{Connection: c, Credential: ops.Credential{Password: "secret"}}
	ctx := context.Background()
	if _, err := Driver().Tables(ctx, req, "0", ""); !errors.Is(err, ops.ErrUnsupported) {
		t.Fatalf("Redis 表层级没有如实报不支持: %v", err)
	}
	if _, err := Driver().Columns(ctx, req, "0", "", "x"); !errors.Is(err, ops.ErrUnsupported) {
		t.Fatalf("Redis 列层级没有如实报不支持: %v", err)
	}
	if _, err := Driver().ReadOnlyQuery(ctx, req, "SELECT 1"); !errors.Is(err, ops.ErrUnsupported) {
		t.Fatalf("Redis SQL 查询没有如实报不支持: %v", err)
	}
}

func TestInjectedDialerIsUsed(t *testing.T) {
	c := testConnection(t)
	dialer := &recordingDialer{err: errors.New("stop")}
	client := clientFor(c, ops.Credential{Password: "secret"}, dialer, 0)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err == nil {
		t.Fatal("注入的拨号器返回错误，Ping 却成功了")
	}
	if dialer.addr != c.Address() {
		t.Fatalf("注入拨号器没有拿到目标地址: %q", dialer.addr)
	}
}

func TestDriverKind(t *testing.T) {
	if Driver().Kind() != ops.KindRedis {
		t.Fatal("驱动类型不对")
	}
}

func TestRedisVersion(t *testing.T) {
	info := "# Server\r\nredis_version:7.4.1\r\nredis_mode:standalone\r\n"
	if got := redisVersion(info); got != "7.4.1" {
		t.Fatalf("redisVersion = %q", got)
	}
	if got := redisVersion("# Server\r\n"); got != "" {
		t.Fatalf("缺版本时返回了 %q", got)
	}
}

func TestProbeErrorClassification(t *testing.T) {
	var probeErr *ops.ProbeError
	if err := redisProbeError(&net.OpError{Op: "dial", Err: errors.New("refused")}); !errors.As(err, &probeErr) || probeErr.Failure != ops.ProbeFailureNetwork {
		t.Fatalf("网络失败没有分类: %v", err)
	}
}
