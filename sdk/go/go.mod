module github.com/MemQL/Engine/sdk/go

go 1.26.8

toolchain go1.27.5

require (
	github.com/MemQL/Engine/component/grpc/gen v1.0.0-alpha.10
	github.com/MemQL/Engine/component/language v1.0.0-alpha.10
	github.com/MemQL/Engine/component/language/ast v1.0.0-alpha.10
	github.com/MemQL/Engine/core v1.0.0-alpha.10
	github.com/stretchr/testify v1.12.1
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/MemQL/Engine/component/language/annotations v1.0.0-alpha.10 // indirect
	github.com/MemQL/Engine/component/language/dslclause v1.0.0-alpha.10 // indirect
	github.com/google/uuid v1.6.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261202194610-22e8acf14972 // indirect
)

replace (
	github.com/MemQL/Engine/component/grpc/gen => ../../component/grpc/gen
	github.com/MemQL/Engine/component/language => ../../component/language
	github.com/MemQL/Engine/component/language/annotations => ../../component/language/annotations
	github.com/MemQL/Engine/component/language/ast => ../../component/language/ast
	github.com/MemQL/Engine/component/language/dslclause => ../../component/language/dslclause
	github.com/MemQL/Engine/core => ../../core
)
