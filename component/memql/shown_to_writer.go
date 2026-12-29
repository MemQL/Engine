package memql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	memorynodes "github.com/MemQL/Engine/component/database/memory-nodes"
	memqlv1 "github.com/MemQL/Engine/component/grpc/gen"
	"github.com/MemQL/Engine/component/language/ast"
)

// WHAT A WRITE TELLS. Who may change a row and who is shown it are two questions where a kind
// says who reads it (RegisterShownBy, RegisterPersonal). The answer to a write holds the whole
// stored row, and a refusal can quote it. Whoever is not shown the row is told its id and what
// they wrote themselves. A personal row is written by its owner alone (someoneElsesPersonal).

// asToldToItsWriter is the answer to a write as its writer is told it.
func (e *MemQLEngine) asToldToItsWriter(ctx context.Context, mutation MutationNode, result *ExecuteResult) (*ExecuteResult, error) {
	if result == nil || len(result.Bundle.GetNodes()) == 0 {
		return result, nil
	}
	row := result.Bundle.Nodes[0]
	if !toldWhatIsKept(ctx, row.GetConcept()) {
		for _, field := range keptOnServer[row.GetConcept()] {
			delete(row.GetPayload().GetFields(), field)
		}
	}
	if !saysWhoReads(ctx, row.GetConcept()) {
		return result, nil
	}
	payload, err := json.Marshal(row.GetPayload().AsMap())
	if err != nil {
		return nil, fmt.Errorf("encoding the row that was written: %w", err)
	}
	stored := memorynodes.MemoryNode{ID: row.GetId(), Concept: row.GetConcept(), CreatedAt: row.GetCreatedAt().AsTime(), Payload: payload}
	if admitRowAuthzBuiltinResult(contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, e), e), stored) {
		return result, nil
	}
	given := mutation.Given
	if !mutation.FromTemplate {
		if err := json.Unmarshal([]byte(mutation.PayloadRaw), &given); err != nil {
			return nil, fmt.Errorf("reading what was written: %w", err)
		}
	}
	if payload, err = json.Marshal(given); err != nil {
		return nil, fmt.Errorf("encoding what was written: %w", err)
	}
	told, err := toAPIMemoryNode(&memorynodes.MemoryNode{Payload: payload})
	if err != nil {
		return nil, err
	}
	return newExecuteResult(&memqlv1.GraphBundle{
		Nodes:   []*memqlv1.MemoryNode{{Id: row.GetId(), Concept: row.GetConcept(), Payload: told.GetPayload()}},
		RootIds: []string{row.GetId()},
	}), nil
}

// someoneElsesPersonal reports whether a row of a personal kind names another owner than whoever
// this context acts for, or none, where a place decides about them. Nobody writes such a row,
// the Owner of the instance included, and whoever has no id owns none: a write that names a new owner would show it to them.
func someoneElsesPersonal(ctx context.Context, concept string, row map[string]any) bool {
	if !IsPersonal(concept) || !goesByPlace(ctx) {
		return false
	}
	decl := rowAuthzDeclFor(concept)
	if decl == nil {
		return true
	}
	owner, _ := row[strings.TrimSpace(decl.Owner)].(string)
	writer := rowAuthzActorUserId(ctx)
	return BareShortId(writer) == "" || !slices.Contains(ownerSpellings(writer), owner)
}

// hiddenFromItsWriter reports whether a kind that says who reads it does not show the writer
// the row as it was stored before the write.
func (e *MemQLEngine) hiddenFromItsWriter(ctx context.Context, concept, id string, stored map[string]any) bool {
	if !saysWhoReads(ctx, concept) {
		return false
	}
	payload, err := json.Marshal(stored)
	return err != nil || rowAuthzAdmits(contextWithAccountScopeMemo(contextWithRankScopeMemo(ctx, e), e), concept, id, payload) != rowAuthzAdmit
}

// misnamedByItsWriter is why a relationship of a row does not lead to its kind, for a writer
// who is not shown the row: what is wrong with what they wrote, or that something stored is.
func (e *MemQLEngine) misnamedByItsWriter(ctx context.Context, concept, written string) error {
	var fields map[string]any
	if err := json.Unmarshal([]byte(written), &fields); err != nil {
		return err
	}
	if err := e.canonicalizeRelationshipFields(ctx, concept, fields); err != nil {
		return err
	}
	return errors.New("the stored row names a row of another kind than it may")
}

// givenFields is the fields of a rendered template that its caller gave, and no other: a value
// that is made of the arguments of the call alone. Who calls, what is configured and what a
// function answers are the server's.
func givenFields(tmpl *FunctionMutationTemplate, rendered map[string]any) map[string]any {
	given := map[string]any{}
	if fields, laidOut := tmpl.PayloadTemplate.(map[string]any); laidOut {
		for name, value := range fields {
			if now, there := rendered[name]; there && madeOfArguments(value) {
				given[name] = now
			}
		}
	} else if madeOfArguments(tmpl.PayloadTemplate) {
		given = maps.Clone(rendered)
	}
	for name, value := range tmpl.PayloadOverlayTemplate {
		delete(given, name)
		if now, there := rendered[name]; there && madeOfArguments(value) {
			given[name] = now
		}
	}
	return given
}

// madeOfArguments reports whether a value of a template names an argument of the call, and
// nothing but arguments and what the template itself spells out.
func madeOfArguments(value any) bool {
	names, alone := false, true
	var look func(any)
	look = func(value any) {
		switch value := value.(type) {
		case map[string]any:
			for _, part := range value {
				look(part)
			}
		case []any:
			for _, part := range value {
				look(part)
			}
		case ast.ExpressionNode:
			ast.WalkV1(value, func(part ast.ExpressionNode) bool {
				switch part := part.(type) {
				case *ast.IdentExpr:
					names, alone = names || part.Name == "args", alone && part.Name == "args"
				case *ast.LiteralExpr, *ast.NilExpr, *ast.MemberExpr, *ast.UnaryExpr, *ast.BinaryExpr, *ast.ListExpr, *ast.MapExpr, *ast.ParenExpr, *ast.TernaryExpr:
				default:
					alone = false
				}
				return true
			})
		default:
			alone = false
		}
	}
	look(value)
	return names && alone
}

func conceptsOf(nodes []memorynodes.MemoryNode) []string {
	var concepts []string
	for _, node := range nodes {
		if !slices.Contains(concepts, node.Concept) {
			concepts = append(concepts, node.Concept)
		}
	}
	return concepts
}
