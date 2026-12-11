module github.com/MemQL/Engine

go 1.26.8

toolchain go1.27.4

require github.com/MemQL/Engine/component/language v0.0.0

require (
	github.com/MemQL/Engine/component/language/annotations v0.0.0 // indirect
	github.com/MemQL/Engine/component/language/ast v0.0.0 // indirect
	github.com/MemQL/Engine/component/language/dslclause v0.0.0 // indirect
	github.com/MemQL/Engine/core v0.0.0 // indirect
)

replace (
	github.com/MemQL/Engine/component/language => ./component/language
	github.com/MemQL/Engine/component/language/annotations => ./component/language/annotations
	github.com/MemQL/Engine/component/language/ast => ./component/language/ast
	github.com/MemQL/Engine/component/language/dslclause => ./component/language/dslclause
	github.com/MemQL/Engine/core => ./core
)
