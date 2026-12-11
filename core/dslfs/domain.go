package dslfs

import "strings"

// domain.go answers which directory segment of a .memql path means what. The
// answers differ, so they live in one place:
//
//	LAST segment    DomainFromFilePath      the file's ambient namespace hint
//	whole directory NamespaceFromFilePath   the file's namespace
//	FIRST segment   RootDomainFromFilePath  the mounted domain the file is in

// VersionFromFilePath returns the version directory of a file path,
// for example "v1" for "mutations/v1/createOrder.memql", or "" when the path
// carries none.
func VersionFromFilePath(path string) string {
	for _, part := range strings.Split(path, "/") {
		if len(part) >= 2 && part[0] == 'v' && part[1] >= '0' && part[1] <= '9' {
			allDigits := true
			for _, ch := range part[1:] {
				if ch < '0' || ch > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return part
			}
		}
	}
	return ""
}

// DomainFromFilePath returns the domain directory containing a mounted .memql
// file: the LAST path segment before the filename that is not a
// v<digits> version directory ("orders" for orders/queries.memql, "bins" for
// inventory/bins/queries.memql).
//
// Loader origin decorations are tolerated: the unified loader stamps slice
// origins as "unified:<path>:<sliceName>", and the prefix would otherwise
// pollute the leading directory segment.
//
// Returns "" when the path carries no directory.
func DomainFromFilePath(path string) string {
	parts := strings.Split(stripOriginDecoration(path), "/")
	for i := len(parts) - 2; i >= 0; i-- {
		part := parts[i]
		if part == "" || part == "." {
			continue
		}
		if VersionFromFilePath(part) == part {
			continue // a v<digits> version directory, not a domain
		}
		return part
	}
	return ""
}

// NamespaceFromFilePath returns the file's NAMESPACE: the whole directory path
// it sits in, slash-joined ("inventory/bins" for inventory/bins/queries.memql,
// "orders" for orders/queries.memql).
//
// A directory is a namespace and a subdirectory is a DIFFERENT namespace, as a
// Go package and its subdirectory are different packages. A concept declared
// in one assembles as `v1:inventory/bins:bin`: the path goes in the domain
// segment, so a node id keeps the arity version:domain:entity that
// core/id.ParseNodeId splits on.
//
// Loader origin decorations are stripped, and `v<digits>` version directories
// are dropped. Returns "" when the path carries no directory.
func NamespaceFromFilePath(path string) string {
	parts := strings.Split(stripOriginDecoration(path), "/")
	if len(parts) < 2 {
		return "" // no directory component: a bare filename has no namespace
	}
	segments := make([]string, 0, len(parts)-1)
	for i := 0; i < len(parts)-1; i++ {
		part := parts[i]
		if part == "" || part == "." {
			continue
		}
		if VersionFromFilePath(part) == part {
			continue // a v<digits> version directory, not a namespace segment
		}
		segments = append(segments, part)
	}
	return strings.Join(segments, "/")
}

// RootDomainFromFilePath returns the FIRST directory segment of a mounted
// .memql file's path: "inventory" for inventory/bins/queries.memql, where
// DomainFromFilePath returns "bins" and NamespaceFromFilePath returns
// "inventory/bins". It answers which mounted domain a file belongs to.
//
// `v<digits>` version directories, a leading "./" or "/", and loader origin
// decorations are skipped. Returns "" when the path carries no directory.
func RootDomainFromFilePath(path string) string {
	parts := strings.Split(stripOriginDecoration(path), "/")
	if len(parts) < 2 {
		return "" // no directory component: a bare filename has no domain
	}
	for i := 0; i < len(parts)-1; i++ {
		part := parts[i]
		if part == "" || part == "." {
			continue
		}
		if VersionFromFilePath(part) == part {
			continue // a v<digits> version directory, not a domain
		}
		return part
	}
	return ""
}

// stripOriginDecoration removes a loader origin prefix ("unified:",
// "dryrun:", ...): a colon-terminated prefix before the first slash is never
// part of the mounted path.
func stripOriginDecoration(path string) string {
	if idx := strings.Index(path, ":"); idx >= 0 &&
		!strings.Contains(path[:idx], "/") && strings.Contains(path[idx+1:], "/") {
		return path[idx+1:]
	}
	return path
}
