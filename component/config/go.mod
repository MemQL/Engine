module github.com/MemQL/Engine/component/config

go 1.26.8

toolchain go1.27.5

require github.com/MemQL/Engine/component/bus/gen v1.0.0-alpha.10

require google.golang.org/protobuf v1.36.12 // indirect

replace github.com/MemQL/Engine/component/bus/gen => ../bus/gen
