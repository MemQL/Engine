module github.com/MemQL/Engine/component/database

go 1.26.8

toolchain go1.27.5

require (
	github.com/MemQL/Engine/component/language v1.0.0-alpha.10
	github.com/MemQL/Engine/component/language/annotations v1.0.0-alpha.10
	github.com/MemQL/Engine/component/language/ast v1.0.0-alpha.10
	github.com/MemQL/Engine/component/provenance v1.0.0-alpha.10
	github.com/MemQL/Engine/core v1.0.0-alpha.10
	github.com/santhosh-tekuri/jsonschema/v5 v5.3.1
	github.com/stretchr/testify v1.12.1
	github.com/uptrace/bun v1.3.0
	github.com/uptrace/bun/dialect/pgdialect v1.3.0
	github.com/uptrace/bun/driver/pgdriver v1.3.0
)

require (
	github.com/MemQL/Engine/component/language/dslclause v1.0.0-alpha.10 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/puzpuzpuz/xsync/v3 v3.5.1 // indirect
	github.com/tmthrgd/go-hex v0.0.0-20190904060850-447a3041c3bc // indirect
	github.com/vmihailenco/msgpack/v5 v5.4.1 // indirect
	github.com/vmihailenco/tagparser/v2 v2.0.0 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	mellium.im/sasl v0.3.2 // indirect
)

replace github.com/MemQL/Engine/component/language => ../language

replace github.com/MemQL/Engine/component/language/annotations => ../language/annotations

replace github.com/MemQL/Engine/component/language/ast => ../language/ast

replace github.com/MemQL/Engine/component/language/dslclause => ../language/dslclause

replace github.com/MemQL/Engine/component/provenance => ../provenance

replace github.com/MemQL/Engine/core => ../../core
