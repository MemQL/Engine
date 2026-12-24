package memql

// inprocess.go -- THE DOOR'S LINE: a second listener of the gRPC server, which
// exists only in the memory of this process.
//
// What an app's door runs for an assistant goes down MemqlService.Stream with
// the assistant's own token, as POST /memql/query does with a person's. That
// token opens no stream at the server's address, so the door does not dial the
// address. It dials this line (Server.DoorDialOptions), where the token is
// admitted and nothing else is (assistant_stream_interceptor.go).
//
// A stream is on the line when the address of its peer is a doorAddr. Only this
// listener makes one and no other package can name the type, so nothing a
// caller sends and no address it has puts a stream here.

import (
	"context"
	"net"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// doorAddr is the address of the line. Its type is what marks a connection.
type doorAddr struct{}

func (doorAddr) Network() string { return "in-process" }
func (doorAddr) String() string  { return "in-process" }

func isDoorAddr(address net.Addr) bool {
	_, ok := address.(doorAddr)
	return ok
}

// onTheDoorsLine reports whether a stream came in on the line.
func onTheDoorsLine(ctx context.Context) bool {
	caller, ok := peer.FromContext(ctx)
	return ok && caller != nil && isDoorAddr(caller.Addr)
}

// doorConn is the server's end of a connection on the line.
type doorConn struct{ net.Conn }

func (doorConn) RemoteAddr() net.Addr { return doorAddr{} }

// doorLine is the listener.
type doorLine struct {
	dialled   chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func newDoorLine() *doorLine {
	return &doorLine{dialled: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *doorLine) Accept() (net.Conn, error) {
	select {
	case conn := <-l.dialled:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *doorLine) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (*doorLine) Addr() net.Addr { return doorAddr{} }

// dial connects to the line. It waits for the server to accept, for as long as
// the line is open and ctx lasts.
func (l *doorLine) dial(ctx context.Context) (net.Conn, error) {
	near, far := net.Pipe()
	var err error
	select {
	case l.dialled <- doorConn{far}:
		return near, nil
	case <-l.closed:
		err = net.ErrClosed
	case <-ctx.Done():
		err = ctx.Err()
	}
	_ = near.Close()
	_ = far.Close()
	return nil, err
}

// DoorDialOptions dials the line inside the process, whatever target it is
// given. The line is looked up at each connection, so a client may be made
// before the server starts and keeps working when it is started again.
func (s *Server) DoorDialOptions() []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			line := s.door.Load()
			if line == nil {
				return nil, status.Error(codes.Unavailable, "the gRPC server is not running")
			}
			return line.dial(ctx)
		}),
	}
}

// doorCredentials are the server's own for every connection except the line's.
// Those bytes never leave the process, so they are not encrypted.
type doorCredentials struct {
	credentials.TransportCredentials
}

func (c doorCredentials) ServerHandshake(conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	if isDoorAddr(conn.RemoteAddr()) {
		return insecure.NewCredentials().ServerHandshake(conn)
	}
	return c.TransportCredentials.ServerHandshake(conn)
}

func (c doorCredentials) Clone() credentials.TransportCredentials {
	return doorCredentials{c.TransportCredentials.Clone()}
}
