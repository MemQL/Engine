module github.com/MemQL/Engine/component/memql

go 1.26.8

toolchain go1.27.4

require (
	github.com/MemQL/Engine/component/config v0.0.0
	github.com/MemQL/Engine/component/language v0.0.0
	github.com/MemQL/Engine/component/language/ast v0.0.0
	github.com/MemQL/Engine/component/language/dslclause v0.0.0
	github.com/MemQL/Engine/core v0.0.0
	github.com/MemQL/Engine/dsl v0.0.0
)

require (
	github.com/MemQL/Engine/component/bus/gen v0.0.0 // indirect
	github.com/MemQL/Engine/component/language/annotations v0.0.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace (
	github.com/MemQL/Engine/component/bus/gen => ../bus/gen
	github.com/MemQL/Engine/component/config => ../config
	github.com/MemQL/Engine/component/language => ../language
	github.com/MemQL/Engine/component/language/annotations => ../language/annotations
	github.com/MemQL/Engine/component/language/ast => ../language/ast
	github.com/MemQL/Engine/component/language/dslclause => ../language/dslclause
	github.com/MemQL/Engine/core => ../../core
	github.com/MemQL/Engine/dsl => ../../dsl
)
