#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
  echo "docker 不可用；真实库验证需要 Docker" >&2
  exit 2
fi

mysql_name=zrcin-ops02-mysql
pg_name=zrcin-ops02-postgres
cleanup() {
  docker rm -f "$mysql_name" "$pg_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker run -d --name "$mysql_name" \
  -e MYSQL_ROOT_PASSWORD=ops02pass -e MYSQL_DATABASE=ops02 \
  -p 127.0.0.1::3306 mysql:8.4 >/dev/null
docker run -d --name "$pg_name" \
  -e POSTGRES_PASSWORD=ops02pass -e POSTGRES_DB=ops02 \
  -p 127.0.0.1::5432 postgres:16 >/dev/null

mysql_port=$(docker port "$mysql_name" 3306 | head -1 | sed 's/.*://')
pg_port=$(docker port "$pg_name" 5432 | head -1 | sed 's/.*://')
echo "mysql=127.0.0.1:$mysql_port postgres=127.0.0.1:$pg_port"

ready=0
for _ in $(seq 1 120); do
  if docker exec "$mysql_name" mysqladmin ping -h127.0.0.1 -uroot -pops02pass --silent >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  docker logs "$mysql_name" | tail -30
  exit 1
fi

ready=0
for _ in $(seq 1 120); do
  if docker exec "$pg_name" pg_isready -h127.0.0.1 -U postgres -d ops02 >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  docker logs "$pg_name" | tail -30
  exit 1
fi

OPS02_MYSQL_HOST=127.0.0.1 OPS02_MYSQL_PORT="$mysql_port" OPS02_MYSQL_USER=root \
OPS02_MYSQL_PASSWORD=ops02pass OPS02_MYSQL_DATABASE=ops02 \
OPS02_POSTGRES_HOST=127.0.0.1 OPS02_POSTGRES_PORT="$pg_port" OPS02_POSTGRES_USER=postgres \
OPS02_POSTGRES_PASSWORD=ops02pass OPS02_POSTGRES_DATABASE=ops02 \
go test ./ops/drivers/mysql ./ops/drivers/postgres -run 'TestReal' -v -count=1

cleanup
trap - EXIT
if docker ps -a --format '{{.Names}}' | grep -q '^zrcin-ops02-'; then
  echo "residual containers:" >&2
  docker ps -a --filter name=zrcin-ops02- >&2
  exit 1
fi
echo "containers cleaned"
