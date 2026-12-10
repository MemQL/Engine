module github.com/MemQL/Engine/component/language

go 1.26.8

toolchain go1.27.4

require (
	github.com/MemQL/Engine/component/language/annotations v0.0.0
	github.com/MemQL/Engine/component/language/ast v0.0.0
	github.com/MemQL/Engine/component/language/dslclause v0.0.0
	github.com/MemQL/Engine/core v0.0.0
)

replace github.com/MemQL/Engine/component/language/annotations => ./annotations

replace github.com/MemQL/Engine/component/language/ast => ./ast

replace github.com/MemQL/Engine/component/language/dslclause => ./dslclause

replace github.com/MemQL/Engine/core => ../../core
