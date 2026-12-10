module github.com/MemQL/Engine/component/events

go 1.26.8

toolchain go1.27.4

require (
	github.com/MemQL/Engine/component/bus v0.0.0
	github.com/MemQL/Engine/component/bus/gen v0.0.0
	github.com/MemQL/Engine/component/grpc/gen v0.0.0
	github.com/MemQL/Engine/core v0.0.0
	google.golang.org/protobuf v1.36.12
)

replace (
	github.com/MemQL/Engine/component/bus => ../bus
	github.com/MemQL/Engine/component/bus/gen => ../bus/gen
	github.com/MemQL/Engine/component/grpc/gen => ../grpc/gen
	github.com/MemQL/Engine/core => ../../core
)
