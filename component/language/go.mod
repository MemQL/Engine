module github.com/MemQL/Engine/component/language

go 1.26.8

toolchain go1.27.5

require (
	github.com/MemQL/Engine/component/language/annotations v1.0.0-alpha.10
	github.com/MemQL/Engine/component/language/ast v1.0.0-alpha.10
	github.com/MemQL/Engine/component/language/dslclause v1.0.0-alpha.10
	github.com/MemQL/Engine/core v1.0.0-alpha.10
)

replace github.com/MemQL/Engine/component/language/annotations => ./annotations

replace github.com/MemQL/Engine/component/language/ast => ./ast

replace github.com/MemQL/Engine/component/language/dslclause => ./dslclause

replace github.com/MemQL/Engine/core => ../../core
