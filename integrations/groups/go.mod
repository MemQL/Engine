module github.com/MemQL/Engine/integrations/groups

go 1.26.8

toolchain go1.27.5

replace (
	github.com/MemQL/Engine/component/auth => ../../component/auth
	github.com/MemQL/Engine/component/automations => ../../component/automations
	github.com/MemQL/Engine/component/bus => ../../component/bus
	github.com/MemQL/Engine/component/bus/gen => ../../component/bus/gen
	github.com/MemQL/Engine/component/config => ../../component/config
	github.com/MemQL/Engine/component/database => ../../component/database
	github.com/MemQL/Engine/component/events => ../../component/events
	github.com/MemQL/Engine/component/frontdoor => ../../component/frontdoor
	github.com/MemQL/Engine/component/grpc/gen => ../../component/grpc/gen
	github.com/MemQL/Engine/component/language => ../../component/language
	github.com/MemQL/Engine/component/language/annotations => ../../component/language/annotations
	github.com/MemQL/Engine/component/language/ast => ../../component/language/ast
	github.com/MemQL/Engine/component/language/dslclause => ../../component/language/dslclause
	github.com/MemQL/Engine/component/memql => ../../component/memql
	github.com/MemQL/Engine/component/metrics => ../../component/metrics
	github.com/MemQL/Engine/component/provenance => ../../component/provenance
	github.com/MemQL/Engine/component/secret => ../../component/secret
	github.com/MemQL/Engine/core => ../../core
	github.com/MemQL/Engine/dsl => ../../dsl
)

require (
	github.com/MemQL/Engine/component/auth v1.0.0-alpha.10
	github.com/MemQL/Engine/component/automations v1.0.0-alpha.10
	github.com/MemQL/Engine/component/database v1.0.0-alpha.10
	github.com/MemQL/Engine/component/events v1.0.0-alpha.10
	github.com/MemQL/Engine/component/language v1.0.0-alpha.10
	github.com/MemQL/Engine/component/memql v1.0.0-alpha.10
	github.com/MemQL/Engine/core v1.0.0-alpha.10
	github.com/MemQL/Engine/dsl v1.0.0-alpha.10
	github.com/stretchr/testify v1.12.1
	github.com/uptrace/bun v1.3.0
	github.com/uptrace/bun/dialect/pgdialect v1.3.0
	github.com/uptrace/bun/driver/pgdriver v1.3.0
)

require (
	github.com/MemQL/Engine/component/bus v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/bus/gen v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/config v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/frontdoor v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/grpc/gen v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/language/annotations v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/language/ast v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/language/dslclause v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/license v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/metrics v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/provenance v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/secret v1.0.0-alpha.10 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dgraph-io/ristretto v0.2.0 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/lib/pq v1.12.3 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/prometheus/client_golang v1.25.0 // indirect
	github.com/prometheus/client_model v0.6.3 // indirect
	github.com/prometheus/common v0.74.0 // indirect
	github.com/prometheus/procfs v0.23.0 // indirect
	github.com/puzpuzpuz/xsync/v3 v3.5.1 // indirect
	github.com/robfig/cron/v3 v3.0.1 // indirect
	github.com/santhosh-tekuri/jsonschema/v5 v5.3.1 // indirect
	github.com/tmthrgd/go-hex v0.0.0-20190904060850-447a3041c3bc // indirect
	github.com/vmihailenco/msgpack/v5 v5.4.1 // indirect
	github.com/vmihailenco/tagparser/v2 v2.0.0 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261202194610-22e8acf14972 // indirect
	google.golang.org/grpc v1.86.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	mellium.im/sasl v0.3.2 // indirect
)

replace github.com/MemQL/Engine/component/license => ../../component/license
