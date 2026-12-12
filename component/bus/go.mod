module github.com/MemQL/Engine/component/bus

go 1.26.8

toolchain go1.27.4

require (
	github.com/MemQL/Engine/component/bus/gen v1.0.0-alpha.4
	google.golang.org/protobuf v1.36.12
)

replace github.com/MemQL/Engine/component/bus/gen => ./gen
