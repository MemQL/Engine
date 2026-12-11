package auth

// EnvOperatorKey names the environment variable carrying the cluster OPERATOR
// credential: the bearer token `Authorization: Operator <key>` that admits a
// gRPC stream as a synthetic cluster owner
// (component/grpc/operator_stream_interceptor.go).
//
// It lives in the AUTH package, not beside secret.EnvMasterKey, because it is
// an authentication credential rather than an encryption key -- and because
// putting the two names in one file is a short step from putting the two
// VALUES in one variable, which is exactly the defect memql#3519 undoes.
//
// The master key is copied wherever the cluster must decrypt: a shell's
// dotfile, every node's environment. Were it also the operator credential, a
// copy in a world-readable dotfile would be a cluster-owner bearer token
// against the cluster over the network. The split costs one more secret to
// rotate and keeps the thing that DECRYPTS apart from the thing that
// AUTHENTICATES.
//
// Unset means the operator path is unavailable and every `Operator` stream is
// refused. That is the safe default and the documented way to disable it.
const EnvOperatorKey = "MEMQL_OPERATOR_KEY"
