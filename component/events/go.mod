module github.com/MemQL/Engine/component/events

go 1.26.8

toolchain go1.27.5

require (
	github.com/MemQL/Engine/component/bus v1.0.0-alpha.10
	github.com/MemQL/Engine/component/bus/gen v1.0.0-alpha.10
	github.com/MemQL/Engine/component/grpc/gen v1.0.0-alpha.10
	github.com/MemQL/Engine/core v1.0.0-alpha.10
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261202194610-22e8acf14972 // indirect
	google.golang.org/grpc v1.86.0 // indirect
)

replace (
	github.com/MemQL/Engine/component/bus => ../bus
	github.com/MemQL/Engine/component/bus/gen => ../bus/gen
	github.com/MemQL/Engine/component/grpc/gen => ../grpc/gen
	github.com/MemQL/Engine/core => ../../core
)
