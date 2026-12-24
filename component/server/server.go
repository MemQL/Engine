package server

import (
	"context"

	"github.com/MemQL/Engine/component/bus"
	"github.com/MemQL/Engine/component/memql"
	"github.com/MemQL/Engine/core/common"
)

type (
	Server struct {
		*NetHTTP
		memoryEngine *memql.MemQLEngine
		wiring       *bus.Wiring
	}
)

const (
	ComponentName = common.ComponentName("server")
)

var (
	loadServerEnvOptionsFn = loadDefaultServerEnvOptions
	envOptionsToArgsFn     = EnvOptionsToArgs
)

func NewServer(args ...ServerArg) (*Server, error) {
	envArgs, err := loadServerArgs()
	if err != nil {
		return nil, err
	}

	srv := &Server{}

	argList := append([]ServerArg{}, envArgs...)
	argList = append(argList, WithStrictServer(srv))
	argList = append(argList, args...)

	netHTTP, err := NewNetHTTP(ComponentName, argList...)
	if err != nil {
		return nil, err
	}

	srv.NetHTTP = netHTTP
	return srv, nil
}

func loadServerArgs() ([]ServerArg, error) {
	opts, err := loadServerEnvOptionsFn()
	if err != nil {
		return nil, err
	}
	return envOptionsToArgsFn(opts)
}

func loadDefaultServerEnvOptions() (ServerEnvOptions, error) {
	return LoadServerEnvOptions(ServerEnvLoader{Prefix: serverEnvPrefix})
}

func (*Server) GetHealthz(ctx context.Context, request GetHealthzRequestObject) (GetHealthzResponseObject, error) {
	_ = ctx
	_ = request
	return buildHealthResponse(), nil
}

func (s *Server) SetMemoryEngine(engine *memql.MemQLEngine) {
	if s == nil {
		return
	}
	s.memoryEngine = engine
}

// AllowsOrigin reports whether the server's CORS rule lets a page of this origin
// read its answers. A browser keeps to the rule by itself. A route that must
// not answer other pages at all asks here.
func (s *Server) AllowsOrigin(origin string) bool {
	return s != nil && s.NetHTTP != nil && originAllowed(s.config.allowedOrigins, origin)
}

func (s *Server) Order() int {
	if s == nil || s.NetHTTP == nil {
		return 100
	}
	return s.NetHTTP.Order()
}

func (s *Server) ComponentName() common.ComponentName {
	return ComponentName
}
