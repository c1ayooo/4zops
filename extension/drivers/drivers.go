// Package drivers registers the five database drivers for the node executor.
// The protocol library itself imports no driver; an embedder that wants the
// full ops surface imports this package and calls Register once.
package drivers

import (
	"sync"

	"github.com/c1ayooo/4zops/ops"
	mongodb "github.com/c1ayooo/4zops/ops/drivers/mongodb"
	mssql "github.com/c1ayooo/4zops/ops/drivers/mssql"
	mysql "github.com/c1ayooo/4zops/ops/drivers/mysql"
	postgres "github.com/c1ayooo/4zops/ops/drivers/postgres"
	redis "github.com/c1ayooo/4zops/ops/drivers/redis"
)

var once sync.Once

// Register installs every database driver. It is idempotent: the node
// executor calls it once per process, and a second call is a no-op.
func Register() {
	once.Do(func() {
		ops.RegisterDBDriver(mysql.Driver())
		ops.RegisterDBDriver(postgres.Driver())
		ops.RegisterDBDriver(mssql.Driver())
		ops.RegisterDBDriver(redis.Driver())
		ops.RegisterDBDriver(mongodb.Driver())
	})
}
